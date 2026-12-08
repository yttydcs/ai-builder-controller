package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
	gorilla "github.com/gorilla/websocket"
	"github.com/jackc/pgx/v5"
	larkevent "github.com/larksuite/oapi-sdk-go/v3/event"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher/callback"
	larkws "github.com/larksuite/oapi-sdk-go/v3/ws"
)

type messageConnector struct {
	version int64
	stop    context.CancelFunc
	done    chan struct{}
}

func (s *Server) superviseMessageConnectors(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	running := map[string]messageConnector{}
	defer func() {
		for _, conn := range running {
			conn.stop()
		}
		for _, conn := range running {
			<-conn.done
		}
	}()
	for {
		if ctx.Err() != nil {
			return
		}
		rows, err := s.messages.pg.Query(ctx, "SELECT "+channelFields+" FROM aib_channels WHERE deleted_at IS NULL AND enabled AND inbound_enabled AND provider IN ('email','feishu','dingtalk')")
		if err == nil {
			var channels []MessageChannel
			channels, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageChannel, error) { return scanMessageChannel(row) })
			if err == nil {
				active := map[string]MessageChannel{}
				for _, c := range channels {
					active[c.ID] = c
				}
				for id, conn := range running {
					if c, ok := active[id]; !ok || c.Version != conn.version {
						conn.stop()
						<-conn.done
						delete(running, id)
					}
				}
				for _, c := range channels {
					if _, ok := running[c.ID]; ok {
						continue
					}
					cfg, err := s.channelConfiguration(c)
					if err != nil {
						log.Print("could not open sealed inbound channel configuration")
						continue
					}
					if !channelReady(c, cfg, true) || c.Provider != "email" && !cfg.StreamMode {
						continue
					}
					connCtx, cancel := context.WithCancel(ctx)
					done := make(chan struct{})
					running[c.ID] = messageConnector{c.Version, cancel, done}
					go func() {
						defer close(done)
						s.runMessageConnector(connCtx, c, cfg)
					}()
				}
			}
		}
		if err != nil && ctx.Err() == nil {
			log.Print("could not load inbound message channels")
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-s.messages.connectorWake:
		}
	}
}

func (s *Server) runMessageConnector(ctx context.Context, c MessageChannel, cfg channelConfig) {
	for ctx.Err() == nil {
		s.connectorStatus(ctx, c, "connecting", false, "")
		var err error
		switch c.Provider {
		case "feishu":
			err = s.receiveFeishuStream(ctx, c, cfg)
		case "dingtalk":
			err = s.receiveDingTalkStream(ctx, c, cfg)
		case "email":
			err = s.receiveIMAP(ctx, c, cfg)
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.connectorStatus(ctx, c, "error", false, inboundConnectionError(c.Provider, err))
		} else {
			s.connectorStatus(ctx, c, "disconnected", false, "")
		}
		wait := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			wait.Stop()
			return
		case <-wait.C:
		}
	}
}

func inboundConnectionError(provider string, err error) string {
	const generic = "The inbound connection failed. Check the provider settings."
	if provider != "feishu" {
		return generic
	}
	// Only persist fixed diagnostics. SDK errors may contain credentials or connection URLs.
	message := strings.ToLower(err.Error())
	var clientErr *larkws.ClientError
	var serverErr *larkws.ServerError
	var code int
	if errors.As(err, &clientErr) {
		code = clientErr.Code
	} else if errors.As(err, &serverErr) {
		code = serverErr.Code
	}
	credential := strings.Contains(message, "credential") || strings.Contains(message, "app_id") ||
		strings.Contains(message, "app_secret") || strings.Contains(message, "app id") ||
		strings.Contains(message, "app secret") || strings.Contains(message, "appid") || strings.Contains(message, "appsecret")
	credentialRejected := strings.Contains(message, "invalid") || strings.Contains(message, "wrong") ||
		strings.Contains(message, "not match") || strings.Contains(message, "not exist")
	if feishuCredentialCode(code) || credential && credentialRejected {
		return "The Feishu connection could not authenticate. Check the App ID and App Secret in the Feishu developer console."
	}
	if strings.Contains(message, "长连接") ||
		(strings.Contains(message, "long connection") || strings.Contains(message, "persistent connection") ||
			strings.Contains(message, "websocket mode") || strings.Contains(message, "subscription mode")) &&
			(strings.Contains(message, "not ") || strings.Contains(message, "disabled") ||
				strings.Contains(message, "enable") || strings.Contains(message, "unsupported")) {
		return "Check that the Feishu app uses long connection mode for event subscriptions, subscribes to im.message.receive_v1 and has a published version."
	}
	return generic
}

func (s *Server) connectorStatus(ctx context.Context, c MessageChannel, status string, connected bool, description string) {
	patch := map[string]any{"status": status, "connected": connected, "lastError": description}
	e := healthEvent{scope: c.Scope, project: c.ProjectID, owner: c.OwnerID, kind: "project_health", ref: c.ProjectID,
		eventType: "channel.disconnected", severity: "warning", subjectKind: "channel", subjectID: c.ID}
	if c.Scope == "system" {
		e.kind, e.ref, e.eventType, e.severity = "system_health", "platform", "system.channel.disconnected", "error"
	}
	if status == "error" && (c.Scope == "system" || c.Scope == "project") && s.messages.observesHealth(e) {
		if err := pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE aib_channels SET status_summary=status_summary || $3::jsonb
 WHERE id=$1 AND version=$2 AND status_summary->>'status' IS DISTINCT FROM 'error'`, c.ID, c.Version, patch)
			if err != nil || tag.RowsAffected() == 0 {
				return err
			}
			e.details = map[string]any{"error": description}
			return s.emitHealthTx(ctx, tx, e)
		}); err == nil {
			s.messages.signal()
			s.messages.signalBulk()
			return
		} else if ctx.Err() == nil {
			log.Print("could not persist inbound channel health event")
		}
	}
	if err := s.channelStatus(ctx, c, patch); err != nil && ctx.Err() == nil {
		log.Print("could not persist inbound channel connection status")
	}
}

type privateLarkLogger struct{}

func (privateLarkLogger) Debug(context.Context, ...any) {}
func (privateLarkLogger) Info(context.Context, ...any)  {}
func (privateLarkLogger) Warn(context.Context, ...any)  {}
func (privateLarkLogger) Error(context.Context, ...any) {}

func (s *Server) feishuMessageDispatcher(c MessageChannel, cfg channelConfig) *dispatcher.EventDispatcher {
	return dispatcher.NewEventDispatcher("", "").OnCustomizedEvent("im.message.receive_v1", func(reqCtx context.Context, event *larkevent.EventReq) error {
		receive, cancel := context.WithTimeout(reqCtx, 2500*time.Millisecond)
		defer cancel()
		in, sender, err := decodeBotEvent("feishu", event.Body, cfg)
		if err != nil {
			return err
		}
		in.feishuStreamAuthenticated = feishuStreamConfigured(c, cfg)
		_, _, err = s.receiveChannelEvent(receive, c, cfg, in, sender, nil)
		return err
	}).OnP2CardActionTrigger(func(reqCtx context.Context, event *callback.CardActionTriggerEvent) (*callback.CardActionTriggerResponse, error) {
		receive, cancel := context.WithTimeout(reqCtx, 2500*time.Millisecond)
		defer cancel()
		return s.handleFeishuStreamCardAction(receive, c, cfg, event)
	})
}

func feishuStreamConfigured(c MessageChannel, cfg channelConfig) bool {
	return c.Provider == "feishu" && cfg.StreamMode && cfg.AppID != "" && cfg.AppSecret != ""
}

func (s *Server) receiveFeishuStream(ctx context.Context, c MessageChannel, cfg channelConfig) error {
	if !feishuStreamConfigured(c, cfg) {
		return errors.New("Feishu long connection credentials are not configured")
	}
	handler := s.feishuMessageDispatcher(c, cfg)
	dial := &gorilla.Dialer{HandshakeTimeout: 8 * time.Second, NetDialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return messageDial(ctx, network, address, s.messages.allowPrivate)
	}}
	client := larkws.NewClient(cfg.AppID, cfg.AppSecret, larkws.WithEventHandler(handler), larkws.WithAutoReconnect(false),
		larkws.WithHttpClient(s.messages.http), larkws.WithWebSocketDialer(dial), larkws.WithLogger(privateLarkLogger{}),
		larkws.WithOnReady(func() { s.connectorStatus(ctx, c, "connected", true, "") }))
	return client.Start(ctx)
}

const dingTalkBotTopic = "/v1.0/im/bot/messages/get"

func (s *Server) receiveDingTalkStream(ctx context.Context, c MessageChannel, cfg channelConfig) error {
	open := map[string]any{"clientId": cfg.AppID, "clientSecret": cfg.AppSecret,
		"subscriptions": []map[string]string{{"type": "CALLBACK", "topic": dingTalkBotTopic}}, "ua": "ai-builder-controller"}
	raw, err := s.messages.postChannelJSON(ctx, "https://api.dingtalk.com/v1.0/gateway/connections/open", nil, open)
	if err != nil {
		return err
	}
	var result struct{ Endpoint, Ticket string }
	if json.Unmarshal(raw, &result) != nil || result.Ticket == "" {
		return errors.New("DingTalk did not return a stream ticket")
	}
	u, err := url.Parse(result.Endpoint)
	if err != nil || u.Scheme != "wss" || u.Host == "" || u.User != nil {
		return errors.New("invalid DingTalk stream endpoint")
	}
	q := u.Query()
	q.Set("ticket", result.Ticket)
	u.RawQuery = q.Encode()
	conn, _, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{HTTPClient: s.messages.http})
	if err != nil {
		return err
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)
	s.connectorStatus(ctx, c, "connected", true, "")
	stream, stopStream := context.WithCancel(ctx)
	pingsStopped := make(chan struct{})
	go func() {
		defer close(pingsStopped)
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-stream.Done():
				return
			case <-tick.C:
				ping, cancel := context.WithTimeout(stream, 5*time.Second)
				err := conn.Ping(ping)
				cancel()
				if err != nil {
					stopStream()
					return
				}
			}
		}
	}()
	defer func() { stopStream(); <-pingsStopped }()
	for {
		_, raw, err := conn.Read(stream)
		if err != nil {
			return err
		}
		var frame struct {
			Type    string
			Headers map[string]string
			Data    string
		}
		if err = json.Unmarshal(raw, &frame); err != nil {
			return err
		}
		response := map[string]any{}
		code := 200
		switch {
		case frame.Type == "SYSTEM" && frame.Headers["topic"] == "disconnect":
			return errors.New("DingTalk requested a reconnect")
		case frame.Type == "SYSTEM" && frame.Headers["topic"] == "ping":
			if err = json.Unmarshal([]byte(frame.Data), &response); err != nil {
				return err
			}
		case frame.Type == "CALLBACK" && frame.Headers["topic"] == dingTalkBotTopic:
			in, sender, err := decodeBotEvent("dingtalk", []byte(frame.Data))
			if err == nil {
				if in.DedupKey == "" {
					in.DedupKey = frame.Headers["messageId"]
				}
				persist, stop := context.WithTimeout(ctx, 1400*time.Millisecond)
				_, _, err = s.receiveChannelEvent(persist, c, cfg, in, sender, nil)
				stop()
			}
			if err != nil {
				code = 500
			}
		}
		data, err := json.Marshal(response)
		if err != nil {
			return err
		}
		ack, err := json.Marshal(map[string]any{"code": code, "message": "OK", "headers": map[string]string{
			"messageId": frame.Headers["messageId"], "contentType": "application/json",
		}, "data": string(data)})
		if err != nil {
			return err
		}
		send, stop := context.WithTimeout(ctx, 2*time.Second)
		err = conn.Write(send, websocket.MessageText, ack)
		stop()
		if err != nil {
			return err
		}
	}
}
