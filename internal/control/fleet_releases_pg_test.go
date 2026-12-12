package control_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/control/fleet"
)

func TestFleetPGNodeReleaseAtomicRangeAndSignature(t *testing.T) {
	pool := fresh(t)
	r := fleetFor(t, pool)
	ctx := t.Context()
	report := fleetReport("ota-unsigned")
	unsigned := enroll(t, r, "owner", "unsigned", report)
	report.InstanceID, report.SignedSelfUpdate = "ota-signed", true
	signed := enroll(t, r, "owner", "signed", report)
	binary := make([]byte, (1<<20)+151)
	for i := range binary {
		binary[i] = byte(i % 211)
	}
	h := sha256.Sum256(binary)
	digest := hex.EncodeToString(h[:])
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	signedMessage := func(version string) []byte {
		return []byte(fmt.Sprintf("ai-builder-node-ota-v1\n%s\nlinux/amd64\n%s\n%d\n", version, digest, len(binary)))
	}
	signature := hex.EncodeToString(ed25519.Sign(private, signedMessage("v2")))
	publish := func(version string) (fleet.Release, error) {
		release, _, err := r.PublishRelease(ctx, fleet.Release{Version: version}, map[string]fleet.ArtifactInput{
			"linux/amd64": {Body: bytes.NewReader(binary), SHA256: digest, Signature: hex.EncodeToString(ed25519.Sign(private, signedMessage(version)))},
		})
		return release, err
	}
	_, _, err = r.PublishRelease(ctx, fleet.Release{Version: "bad"}, map[string]fleet.ArtifactInput{
		"linux/amd64": {Body: bytes.NewReader(binary), SHA256: digest},
		"linux/arm64": {Body: bytes.NewReader([]byte("wrong digest")), SHA256: digest},
	})
	status(t, err, "CHECKSUM_MISMATCH")
	if pgValue[int](t, pool, "SELECT count(*) FROM aib_node_releases") != 0 || pgValue[int](t, pool, "SELECT count(*) FROM aib_node_artifacts") != 0 {
		t.Fatal("invalid multi-platform release leaked data")
	}
	// A real SQL failure after writing the manifest must also roll back.
	exec(t, pool, `ALTER TABLE aib_node_artifacts ADD CHECK (version <> 'reject' OR part=0)`)
	_, err = publish("reject")
	if err == nil || pgValue[int](t, pool, "SELECT count(*) FROM aib_node_releases") != 0 ||
		pgValue[int](t, pool, "SELECT count(*) FROM aib_node_artifacts") != 0 {
		t.Fatalf("atomic SQL rollback: %v", err)
	}
	release, err := publish("v2")
	must(t, err)
	if release.Artifacts["linux/amd64"].Signature != signature ||
		pgValue[int](t, pool, "SELECT count(*) FROM aib_node_artifacts WHERE version='v2'") != 2 {
		t.Fatalf("published %#v", release)
	}
	_, _, err = r.PublishRelease(ctx, fleet.Release{Version: "v2"}, map[string]fleet.ArtifactInput{
		"linux/amd64": {Body: bytes.NewReader(binary), SHA256: digest},
	})
	status(t, err, "RELEASE_CONFLICT")
	a, cmdChanges, err := r.QueueNodeUpdate(ctx, "owner", fleet.NodeUpdateRequest{MachineID: unsigned.MachineID, Version: "v2", RequireIdle: true}, now)
	must(t, err)
	b, _, err := r.QueueNodeUpdate(ctx, "owner", fleet.NodeUpdateRequest{MachineID: signed.MachineID, Version: "v2"}, now)
	must(t, err)
	if _, ok := a.Payload["signature"]; ok || b.Payload["signature"] != signature || len(cmdChanges) != 2 {
		t.Fatalf("capability gate %v / %v", a.Payload, b.Payload)
	}
	_, err = r.DeleteRelease(ctx, "v2")
	status(t, err, "RELEASE_IN_USE")
	changes, err := r.NoteDownload(ctx, signed, "v2", "linux/amd64", now)
	must(t, err)
	if len(changes) != 1 {
		t.Fatal("missing OTA download change")
	}
	_, err = r.AcknowledgeNodeUpdate(ctx, signed, b.ID, fleet.CommandResult{OK: true}, now)
	must(t, err)
	report.InstanceID, report.Version = "ota-signed-restarted", "v2"
	hb, err := r.Heartbeat(ctx, signed.MachineID, signed.Token, report, now.Add(time.Second))
	must(t, err)
	if hb.Retired == nil || hb.Machine.UpdateStatus != "idle" ||
		pgValue[string](t, pool, "SELECT status FROM aib_cp_node_update_jobs WHERE command_id=$1", b.ID) != "succeeded" {
		t.Fatalf("OTA completion %#v", hb)
	}

	_, err = publish("snapshot")
	must(t, err)
	meta, reader, err := r.OpenArtifact(ctx, unsigned, "snapshot", "linux/amd64", now)
	must(t, err)
	t.Cleanup(func() { must(t, reader.Close()) })
	// Delete after acquiring the manifest snapshot and before reading either chunk.
	_, err = r.DeleteRelease(ctx, "snapshot")
	must(t, err)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	from, to := (1<<20)-10, (1<<20)+23
	request.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", from, to))
	response := httptest.NewRecorder()
	response.Header().Set("X-Checksum-SHA256", meta.SHA256)
	response.Header().Set("X-Signature-Ed25519", meta.Signature)
	http.ServeContent(response, request, meta.Filename, time.Time{}, reader)
	sig, err := hex.DecodeString(response.Header().Get("X-Signature-Ed25519"))
	must(t, err)
	if response.Code != 206 || !bytes.Equal(response.Body.Bytes(), binary[from:to+1]) ||
		response.Header().Get("X-Checksum-SHA256") != digest || !ed25519.Verify(pub, signedMessage("snapshot"), sig) {
		t.Fatalf("snapshot range status=%d length=%d headers=%v", response.Code, response.Body.Len(), response.Header())
	}
	_, _, err = r.OpenArtifact(ctx, unsigned, "snapshot", "linux/amd64", now)
	status(t, err, "NOT_FOUND")
}
