package agentplatform

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	stdmail "net/mail"
	"net/smtp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	_ "github.com/emersion/go-message/charset"
	"github.com/emersion/go-message/mail"
	"golang.org/x/net/html"
)

func (s *Server) sendEmail(ctx context.Context, cfg channelConfig, in channelMessage, id string) (string, error) {
	from, err := stdmail.ParseAddress(cfg.SMTPFrom)
	if err != nil {
		return "", invalid("Configure a valid SMTP sender address.")
	}
	recipients, err := stdmail.ParseAddressList(in.To)
	if err != nil {
		return "", invalid("Provide valid outbound email addresses in to.")
	}
	if strings.ContainsAny(in.Subject, "\r\n\x00") {
		return "", invalid("Email subject cannot contain control characters or line breaks.")
	}
	if in.Subject == "" {
		in.Subject = "AI Builder message"
	}
	port := cfg.SMTPPort
	if port == 0 {
		if cfg.SMTPTLS {
			port = 465
		} else {
			port = 587
		}
	}
	addr := net.JoinHostPort(cfg.SMTPHost, strconv.Itoa(port))
	conn, err := messageDial(ctx, "tcp", addr, s.messages.allowPrivate)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err = conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return "", err
	}
	config := &tls.Config{ServerName: cfg.SMTPHost, MinVersion: tls.VersionTLS12}
	transport := conn
	direct := cfg.SMTPTLS || port == 465
	if direct {
		transport = tls.Client(conn, config)
	}
	client, err := smtp.NewClient(transport, cfg.SMTPHost)
	if err != nil {
		return "", err
	}
	defer client.Close()
	if !direct {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return "", errors.New("SMTP server does not offer STARTTLS")
		}
		if err = client.StartTLS(config); err != nil {
			return "", err
		}
	}
	if cfg.SMTPUser != "" {
		if err = client.Auth(smtp.PlainAuth("", cfg.SMTPUser, cfg.SMTPPassword, cfg.SMTPHost)); err != nil {
			return "", err
		}
	}
	if err = client.Mail(from.Address); err != nil {
		return "", err
	}
	var to []string
	for _, r := range recipients {
		if err = client.Rcpt(r.Address); err != nil {
			return "", err
		}
		to = append(to, r.String())
	}
	msgID := id + "@ai-builder.local"
	var body bytes.Buffer
	fmt.Fprintf(&body, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n",
		from.String(), strings.Join(to, ", "), mime.QEncoding.Encode("UTF-8", in.Subject), s.now().Format(time.RFC1123Z), msgID)
	encoded := quotedprintable.NewWriter(&body)
	if _, err = encoded.Write([]byte(in.Text)); err != nil {
		return "", err
	}
	if err = encoded.Close(); err != nil {
		return "", err
	}
	writer, err := client.Data()
	if err != nil {
		return "", err
	}
	if _, err = body.WriteTo(writer); err != nil {
		return "", err
	}
	if err = writer.Close(); err != nil {
		return "", err
	}
	return msgID, nil
}

func (s *Server) receiveIMAP(ctx context.Context, c MessageChannel, cfg channelConfig) error {
	port := cfg.IMAPPort
	if port == 0 {
		if cfg.IMAPTLS {
			port = 993
		} else {
			port = 143
		}
	}
	conn, err := messageDial(ctx, "tcp", net.JoinHostPort(cfg.IMAPHost, strconv.Itoa(port)), s.messages.allowPrivate)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	wake := make(chan struct{}, 1)
	tlsConfig := &tls.Config{ServerName: cfg.IMAPHost, MinVersion: tls.VersionTLS12}
	options := &imapclient.Options{TLSConfig: tlsConfig, UnilateralDataHandler: &imapclient.UnilateralDataHandler{
		Mailbox: func(data *imapclient.UnilateralDataMailbox) {
			if data.NumMessages != nil {
				select {
				case wake <- struct{}{}:
				default:
				}
			}
		},
	}}
	var client *imapclient.Client
	if cfg.IMAPTLS || port == 993 {
		client = imapclient.New(tls.Client(conn, tlsConfig), options)
	} else {
		client, err = imapclient.NewStartTLS(conn, options)
		if err != nil {
			return err
		}
	}
	defer client.Close()
	if err = client.Login(cfg.IMAPUser, cfg.IMAPPassword).Wait(); err != nil {
		return err
	}
	if cfg.IMAPFolder == "" {
		cfg.IMAPFolder = "INBOX"
	}
	folder, err := client.Select(cfg.IMAPFolder, &imap.SelectOptions{ReadOnly: true}).Wait()
	if err != nil {
		return err
	}
	current, err := loadMessageChannel(ctx, s.messages.pg, c.ID, false)
	if err != nil {
		return err
	}
	if current.Version != c.Version {
		return conflict("The mailbox configuration changed.")
	}
	last := current.status.LastUID
	if current.status.UIDValidity != folder.UIDValidity {
		last = 0
	}
	s.connectorStatus(ctx, c, "connected", true, "")
	for ctx.Err() == nil {
		var set imap.UIDSet
		if last != ^uint32(0) {
			set.AddRange(imap.UID(last+1), 0)
		}
		if len(set) > 0 {
			found, err := client.UIDSearch(&imap.SearchCriteria{UID: []imap.UIDSet{set}}, nil).Wait()
			if err != nil {
				return err
			}
			uids := found.AllUIDs()
			slices.Sort(uids)
			for _, uid := range uids {
				if uint32(uid) <= last {
					continue
				}
				cursor := map[string]any{"uidValidity": folder.UIDValidity, "lastUid": uid}
				if err = s.fetchMailboxEvent(ctx, client, c, cfg, uid, folder.UIDValidity, cursor); err != nil {
					return err
				}
				last = uint32(uid)
			}
		}
		timer := time.NewTimer(30 * time.Second)
		var idle *imapclient.IdleCommand
		if client.Caps().Has(imap.CapIdle) {
			idle, err = client.Idle()
			if err != nil {
				timer.Stop()
				return err
			}
		}
		select {
		case <-ctx.Done():
		case <-wake:
		case <-timer.C:
		}
		timer.Stop()
		if idle != nil {
			if err = idle.Close(); err != nil {
				return err
			}
			if err = idle.Wait(); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

type mailAsset struct {
	name    string
	content []byte
}

func (s *Server) fetchMailboxEvent(ctx context.Context, client *imapclient.Client, c MessageChannel, cfg channelConfig, uid imap.UID, validity uint32, cursor map[string]any) error {
	limit := 2*s.resources.limits.MaxAssetBytes + 1<<20
	section := &imap.FetchItemBodySection{Peek: true, Partial: &imap.SectionPartial{Size: limit + 1}}
	cmd := client.Fetch(imap.UIDSetNum(uid), &imap.FetchOptions{BodySection: []*imap.FetchItemBodySection{section}})
	var raw []byte
	for msg := cmd.Next(); msg != nil; msg = cmd.Next() {
		for item := msg.Next(); item != nil; item = msg.Next() {
			if body, ok := item.(imapclient.FetchItemDataBodySection); ok && body.Literal != nil {
				var err error
				raw, err = io.ReadAll(io.LimitReader(body.Literal, limit+1))
				if err != nil {
					_ = cmd.Close()
					return err
				}
			}
		}
	}
	if err := cmd.Close(); err != nil {
		return err
	}
	if len(raw) == 0 {
		return s.channelStatus(ctx, c, cursor)
	}
	key := fmt.Sprintf("imap:%d:%d", validity, uid)
	in, assets, parseErr := parseChannelMail(raw, s.resources.limits.MaxAssetBytes)
	if int64(len(raw)) > limit || parseErr != nil {
		in = eventEmitInput{Summary: "Email could not be parsed within the file limits", EventType: "email.import_error", DedupKey: key}
		_, _, err := s.receiveChannelEvent(ctx, c, cfg, in, "", cursor)
		return err
	}
	if in.DedupKey == "" {
		in.DedupKey = key
	}
	from := in.Sender
	if sender, err := stdmail.ParseAddress(cfg.SMTPFrom); err == nil && strings.EqualFold(sender.Address, from) {
		return s.channelStatus(ctx, c, cursor)
	}
	if len(assets) > 0 {
		var err error
		in.attachments, err = s.saveMailAssets(c, in.DedupKey, assets)
		if err != nil {
			return err
		}
	}
	_, _, err := s.receiveChannelEvent(ctx, c, cfg, in, from, cursor)
	return err
}

func parseChannelMail(raw []byte, limit int64) (eventEmitInput, []mailAsset, error) {
	reader, err := mail.CreateReader(bytes.NewReader(raw))
	if err != nil {
		return eventEmitInput{}, nil, err
	}
	defer reader.Close()
	subject, _ := reader.Header.Subject()
	subject = strings.ReplaceAll(subject, "\x00", "�")
	id, _ := reader.Header.MessageID()
	from, _ := reader.Header.AddressList("From")
	sender := ""
	if len(from) > 0 {
		sender = from[0].Address
	}
	var plain, htmlText string
	var assets []mailAsset
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return eventEmitInput{}, nil, err
		}
		switch h := part.Header.(type) {
		case *mail.InlineHeader:
			typ, _, _ := h.ContentType()
			if typ == "text/plain" || typ == "text/html" {
				body, err := io.ReadAll(io.LimitReader(part.Body, 1<<20))
				if err != nil {
					return eventEmitInput{}, nil, err
				}
				if typ == "text/plain" {
					plain = string(body)
				} else {
					htmlText = mailHTMLText(body)
				}
			}
		case *mail.AttachmentHeader:
			name, _ := h.Filename()
			if !resourceFilename(name) {
				name = fmt.Sprintf("attachment-%d", len(assets)+1)
			}
			content, err := io.ReadAll(io.LimitReader(part.Body, limit+1))
			if err != nil {
				return eventEmitInput{}, nil, err
			}
			if int64(len(content)) > limit {
				return eventEmitInput{}, nil, invalid("An email attachment exceeds the file limit.")
			}
			assets = append(assets, mailAsset{name, content})
		}
	}
	if plain == "" {
		plain = htmlText
	}
	plain = strings.ReplaceAll(plain, "\x00", "�")
	summary := strings.TrimSpace(subject)
	if summary == "" {
		summary, _ = truncateUTF8Bytes(strings.TrimSpace(plain), 2048)
	}
	if summary == "" {
		summary = "Email message"
	}
	payload, err := json.Marshal(map[string]string{"subject": subject, "from": sender, "text": plain, "messageId": id})
	return eventEmitInput{Summary: strings.ReplaceAll(summary, "\x00", "�"), Sender: sender, DedupKey: id, EventType: "email.received", Payload: payload}, assets, err
}

func mailHTMLText(raw []byte) string {
	var b strings.Builder
	parser := html.NewTokenizer(bytes.NewReader(raw))
	hidden := ""
	for {
		switch parser.Next() {
		case html.ErrorToken:
			return strings.Join(strings.Fields(b.String()), " ")
		case html.StartTagToken:
			tag, _ := parser.TagName()
			if string(tag) == "script" || string(tag) == "style" {
				hidden = string(tag)
			}
		case html.EndTagToken:
			tag, _ := parser.TagName()
			if string(tag) == hidden {
				hidden = ""
			}
			b.WriteByte(' ')
		case html.TextToken:
			if hidden == "" {
				b.Write(parser.Text())
			}
		}
	}
}

func (s *Server) saveMailAssets(c MessageChannel, key string, assets []mailAsset) ([]eventAttachment, error) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	a := moduleIdentity{userID: c.OwnerID}
	if st.Users[c.OwnerID] == nil || !editable(a.scriptRole(st, c.OwnerID, c.ProjectID)) {
		return nil, messageForbidden()
	}
	d := s.resources
	d.mu.Lock()
	defer d.mu.Unlock()
	next := d.state
	next.Records = make(map[string]personalResource, len(d.state.Records)+len(assets))
	for id, r := range d.state.Records {
		next.Records[id] = r
	}
	var blobs []string
	defer func() {
		for _, id := range blobs {
			d.removeUnreferenced(id)
		}
	}()
	out := make([]eventAttachment, 0, len(assets))
	for i, asset := range assets {
		hash := digest(asset.content)
		id := "asset_" + digest([]byte(c.ID + "\x00" + key + "\x00" + strconv.Itoa(i) + "\x00" + hash))[:32]
		record, ok := next.Records[id]
		if !ok {
			blob, err := newID("blob_")
			if err != nil {
				return nil, err
			}
			now := s.now()
			record = personalResource{ID: id, Kind: "asset", OwnerID: c.OwnerID, ProjectID: c.ProjectID, Name: asset.name, Size: int64(len(asset.content)),
				Hash: hash, BlobID: blob, MediaType: http.DetectContentType(asset.content), Version: 1, CreatedAt: now, UpdatedAt: now}
			if err = s.checkResourceQuota(next, record); err != nil {
				return nil, err
			}
			blobs = append(blobs, blob)
			if err = d.writeBlob(blob, asset.content); err != nil {
				return nil, err
			}
			next.Records[id] = record
		}
		out = append(out, eventAttachment{record.ID, record.Name, record.MediaType, record.Size})
	}
	if len(blobs) > 0 {
		if err := d.save(next); err != nil {
			return nil, err
		}
	}
	return out, nil
}
