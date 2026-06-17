package daemon

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TeoSlayer/pilotprotocol/pkg/daemon/transport"
	"github.com/TeoSlayer/pilotprotocol/pkg/protocol"
)

func installReplayTestCrypto(t *testing.T, tm, peer *TunnelManager, peerNode uint32) (*peerCrypto, *peerCrypto) {
	t.Helper()

	recvPC, err := tm.deriveSecret(peer.pubKey)
	if err != nil {
		t.Fatalf("derive receive secret: %v", err)
	}
	sendPC, err := peer.deriveSecret(tm.pubKey)
	if err != nil {
		t.Fatalf("derive send secret: %v", err)
	}

	tm.mu.Lock()
	tm.crypto[peerNode] = recvPC
	tm.mu.Unlock()

	return recvPC, sendPC
}

func replayTestPacket(t *testing.T, srcNode, dstNode uint32, seq uint32) []byte {
	t.Helper()

	pkt := &protocol.Packet{
		Version:  protocol.Version,
		Flags:    protocol.FlagSYN,
		Protocol: protocol.ProtoStream,
		Src:      protocol.Addr{Node: srcNode},
		Dst:      protocol.Addr{Node: dstNode},
		SrcPort:  protocol.PortEphemeralMin,
		DstPort:  protocol.PortManagedScore,
		Seq:      seq,
		Window:   1,
	}
	plaintext, err := pkt.Marshal()
	if err != nil {
		t.Fatalf("marshal packet: %v", err)
	}
	return plaintext
}

func replayTestEncryptedBody(t *testing.T, peer *TunnelManager, pc *peerCrypto, plaintext []byte, counter uint64) []byte {
	t.Helper()

	if counter == 0 {
		t.Fatalf("test helper only builds non-zero counters")
	}
	atomic.StoreUint64(&pc.nonce, counter-1)
	frame := peer.encryptFrame(pc, plaintext)
	body := make([]byte, len(frame)-4)
	copy(body, frame[4:])
	return body
}

func replayTestEndpoint() transport.Endpoint {
	return transport.NewUDPEndpoint(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43210})
}

func TestDecryptFailureDoesNotAdvanceReplayHighWater(t *testing.T) {
	const (
		localNode = uint32(45491)
		peerNode  = uint32(45981)
	)

	tm, _ := newAuthKEXTestTunnel(t, localNode)
	defer tm.Close()
	peer, _ := newAuthKEXTestTunnel(t, peerNode)
	defer peer.Close()

	recvPC, sendPC := installReplayTestCrypto(t, tm, peer, peerNode)
	recvPC.replayMu.Lock()
	if !recvPC.checkAndRecordNonce(100) {
		t.Fatalf("failed to seed replay window")
	}
	beforeBitmap := recvPC.replayBitmap
	recvPC.replayMu.Unlock()

	bad := replayTestEncryptedBody(t, peer, sendPC, replayTestPacket(t, peerNode, localNode, 1), 10000)
	bad[len(bad)-1] ^= 0xff
	beforeFailures := atomic.LoadUint64(&tm.EncryptFail)

	tm.handleEncrypted(bad, replayTestEndpoint(), false)

	if got := atomic.LoadUint64(&tm.EncryptFail); got != beforeFailures+1 {
		t.Fatalf("EncryptFail = %d, want %d", got, beforeFailures+1)
	}
	recvPC.replayMu.Lock()
	defer recvPC.replayMu.Unlock()
	if recvPC.maxRecvNonce != 100 {
		t.Fatalf("maxRecvNonce = %d, want 100", recvPC.maxRecvNonce)
	}
	if recvPC.replayBitmap != beforeBitmap {
		t.Fatalf("decrypt failure mutated replay bitmap")
	}
}

func TestDecryptFailureDoesNotPoisonLaterValidPacket(t *testing.T) {
	const (
		localNode = uint32(45491)
		peerNode  = uint32(45981)
	)

	tm, _ := newAuthKEXTestTunnel(t, localNode)
	defer tm.Close()
	peer, _ := newAuthKEXTestTunnel(t, peerNode)
	defer peer.Close()

	recvPC, sendPC := installReplayTestCrypto(t, tm, peer, peerNode)
	recvPC.replayMu.Lock()
	if !recvPC.checkAndRecordNonce(100) {
		t.Fatalf("failed to seed replay window")
	}
	recvPC.replayMu.Unlock()

	bad := replayTestEncryptedBody(t, peer, sendPC, replayTestPacket(t, peerNode, localNode, 1), 10000)
	bad[len(bad)-1] ^= 0xff
	tm.handleEncrypted(bad, replayTestEndpoint(), false)

	validSendPC, err := peer.deriveSecret(tm.pubKey)
	if err != nil {
		t.Fatalf("derive fresh send secret: %v", err)
	}
	valid := replayTestEncryptedBody(t, peer, validSendPC, replayTestPacket(t, peerNode, localNode, 2), 101)
	tm.handleEncrypted(valid, replayTestEndpoint(), false)

	select {
	case got := <-tm.recvCh:
		if got.Packet.Seq != 2 {
			t.Fatalf("delivered packet seq = %d, want 2", got.Packet.Seq)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("valid packet after decrypt failure was not delivered")
	}

	recvPC.replayMu.Lock()
	defer recvPC.replayMu.Unlock()
	if recvPC.maxRecvNonce != 101 {
		t.Fatalf("maxRecvNonce = %d, want 101", recvPC.maxRecvNonce)
	}
}
