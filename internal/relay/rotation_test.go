package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/link"
	"github.com/hassan200503/viaduct/internal/proto"
	"github.com/hassan200503/viaduct/internal/secure"
)

func TestNodeKeyRotationEndpointAndHello(t *testing.T) {
	f := startRelay(t, true)
	tokens, err := f.svc.Mint(1)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	cfg, files := f.enrollNode(t, tokens[0])
	master, err := auth.DecodeEnvelope(f.srv.cfg.Enroll.E2EKey, 32)
	if err != nil {
		t.Fatalf("decode master: %v", err)
	}

	rotatedID, err := f.svc.RotateNode(cfg.NodeID)
	if err != nil {
		t.Fatalf("RotateNode: %v", err)
	}
	if rotatedID != cfg.NodeID+"@2" {
		t.Fatalf("rotated key id = %q, want %s@2", rotatedID, cfg.NodeID)
	}

	// The node-key endpoint returns the derived epoch key, never the master.
	body := fmt.Sprintf(`{"node_id":%q,"token":%q}`, cfg.NodeID, cfg.Token)
	resp, err := http.Post(f.healthURL+"/node-key", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST /node-key: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /node-key status = %d, want 200", resp.StatusCode)
	}
	var bundle struct {
		KeyID  string `json:"key_id"`
		E2EKey string `json:"e2e_key"`
		Epoch  int    `json:"epoch"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&bundle); err != nil {
		t.Fatalf("decode /node-key: %v", err)
	}
	if bundle.KeyID != rotatedID || bundle.Epoch != 2 {
		t.Fatalf("/node-key = %q epoch %d, want %q epoch 2", bundle.KeyID, bundle.Epoch, rotatedID)
	}
	gotKey, err := auth.DecodeEnvelope(bundle.E2EKey, 32)
	if err != nil {
		t.Fatalf("decode returned key: %v", err)
	}
	wantKey, err := secure.DeriveNodeKeyEpoch(master, cfg.NodeID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotKey, wantKey) || bundle.E2EKey == f.srv.cfg.Enroll.E2EKey {
		t.Fatal("/node-key did not return the expected rotated derived key")
	}

	// A wrong token is refused without revealing whether the node exists.
	bad := fmt.Sprintf(`{"node_id":%q,"token":%q}`, cfg.NodeID, tokens[0]+"x")
	resp2, err := http.Post(f.healthURL+"/node-key", "application/json", strings.NewReader(bad))
	if err != nil {
		t.Fatalf("POST /node-key bad: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("bad token status = %d, want 403", resp2.StatusCode)
	}

	tlsCfg, err := certgen.ClientTLSConfig(files.cert, files.key, files.ca, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	token := nodeTokenBytes(t, cfg)
	// Overlap: the previous epoch key id still authenticates.
	old, _, err := link.DialNodeKey(context.Background(), tlsCfg, f.relayAddr, "agent", token, cfg.NodeID, cfg.KeyID)
	if err != nil {
		t.Fatalf("previous epoch key id rejected during overlap: %v", err)
	}
	old.Close()
	// A forged epoch is rejected.
	if bad, _, err := link.DialNodeKey(context.Background(), tlsCfg, f.relayAddr, "agent", token, cfg.NodeID, cfg.NodeID+"@9"); err == nil {
		bad.Close()
		t.Fatal("unknown key epoch was accepted")
	}
	// The current epoch key id authenticates and is advertised to the client.
	cur, _, err := link.DialNodeKey(context.Background(), tlsCfg, f.relayAddr, "agent", token, cfg.NodeID, rotatedID)
	if err != nil {
		t.Fatalf("current epoch key id rejected: %v", err)
	}
	defer cur.Close()

	clientTLS, err := certgen.ClientTLSConfig(f.clientCert.cert, f.clientCert.key, f.clientCert.ca, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	client, _, err := link.Dial(context.Background(), clientTLS, f.relayAddr, "client", f.clientTok)
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	defer client.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("client did not receive PEER_READY")
		}
		frm, err := client.Read()
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		if frm.Type == proto.TPing {
			continue
		}
		if frm.Type != proto.TPeerReady {
			continue
		}
		var ready proto.PeerReady
		if err := proto.Unmarshal(frm.Payload, &ready); err != nil {
			t.Fatal(err)
		}
		if ready.NodeID != rotatedID {
			t.Fatalf("PEER_READY key id = %q, want %q", ready.NodeID, rotatedID)
		}
		break
	}
}
