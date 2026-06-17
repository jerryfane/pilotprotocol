package daemon

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestPostDecryptDuplicateDropsSecondPacket(t *testing.T) {
	const (
		localNode = uint32(45491)
		peerNode  = uint32(45981)
	)

	tm, _ := newAuthKEXTestTunnel(t, localNode)
	defer tm.Close()
	peer, _ := newAuthKEXTestTunnel(t, peerNode)
	defer peer.Close()

	recvPC, sendPC := installReplayTestCrypto(t, tm, peer, peerNode)
	body := replayTestEncryptedBody(t, peer, sendPC, replayTestPacket(t, peerNode, localNode, 1), 1)
	beforeFailures := atomic.LoadUint64(&tm.EncryptFail)

	tm.handleEncrypted(body, replayTestEndpoint(), false)
	tm.handleEncrypted(body, replayTestEndpoint(), false)

	delivered := 0
	deadline := time.After(150 * time.Millisecond)
	for {
		select {
		case got := <-tm.recvCh:
			delivered++
			if got.Packet.Seq != 1 {
				t.Fatalf("delivered packet seq = %d, want 1", got.Packet.Seq)
			}
			if delivered > 1 {
				t.Fatalf("duplicate encrypted frame delivered %d packets", delivered)
			}
		case <-deadline:
			if delivered != 1 {
				t.Fatalf("delivered packets = %d, want 1", delivered)
			}
			if got := atomic.LoadUint64(&tm.EncryptFail); got != beforeFailures {
				t.Fatalf("EncryptFail = %d, want %d", got, beforeFailures)
			}
			recvPC.replayMu.Lock()
			defer recvPC.replayMu.Unlock()
			if recvPC.maxRecvNonce != 1 {
				t.Fatalf("maxRecvNonce = %d, want 1", recvPC.maxRecvNonce)
			}
			return
		}
	}
}

func TestReplayPrecheckCanBeInvalidatedBeforeRecord(t *testing.T) {
	pc := &peerCrypto{}
	pc.replayMu.Lock()
	defer pc.replayMu.Unlock()
	if !pc.checkAndRecordNonce(100) {
		t.Fatalf("failed to seed replay window")
	}
	if !pc.wouldAcceptNonce(101) {
		t.Fatalf("counter 101 should pass read-only precheck")
	}
	if !pc.checkAndRecordNonce(101) {
		t.Fatalf("first post-auth record of counter 101 failed")
	}
	if pc.checkAndRecordNonce(101) {
		t.Fatalf("second post-auth record of counter 101 succeeded")
	}
	if pc.maxRecvNonce != 101 {
		t.Fatalf("maxRecvNonce = %d, want 101", pc.maxRecvNonce)
	}
}
