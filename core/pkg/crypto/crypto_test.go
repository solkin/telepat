package crypto

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"
)

func TestIdentityAndSealedEnvelope(t *testing.T) {
	alice, err := GenerateIdentity(0)
	if err != nil {
		t.Fatalf("gen alice: %v", err)
	}
	bob, err := GenerateIdentity(0)
	if err != nil {
		t.Fatalf("gen bob: %v", err)
	}

	// Reconstruct from raw seed and full private key.
	reAlice, err := IdentityFromRaw(alice.IKPriv.Seed(), alice.EKPriv, alice.EKValidUntil)
	if err != nil || reAlice.PeerID != alice.PeerID {
		t.Fatalf("reconstruct from seed failed: %v", err)
	}
	reBob, err := IdentityFromRaw(bob.IKPriv, bob.EKPriv, bob.EKValidUntil)
	if err != nil || reBob.PeerID != bob.PeerID {
		t.Fatalf("reconstruct from full key failed: %v", err)
	}

	plain := []byte(`{"kind":"dial_offer","session_id":"0102030405060708"}`)
	nonce, ct, err := SealEnvelope(alice.EKPriv, bob.EKPub, plain)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	got, err := OpenEnvelope(bob.EKPriv, alice.EKPub, nonce, ct)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open mismatch: err=%v got=%q", err, got)
	}

	// Tampered ciphertext must fail AEAD authentication.
	ct[0] ^= 0xFF
	if _, err := OpenEnvelope(bob.EKPriv, alice.EKPub, nonce, ct); err == nil {
		t.Fatal("expected AEAD failure on tampered ciphertext")
	}

	// Symmetric punch key derivation.
	sid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	na := []byte("0123456789abcdef")
	nb := []byte("fedcba9876543210")
	kA, err := DerivePunchKey(alice.EKPriv, bob.EKPub, sid, na, nb)
	if err != nil {
		t.Fatalf("derive A: %v", err)
	}
	kB, err := DerivePunchKey(bob.EKPriv, alice.EKPub, sid, na, nb)
	if err != nil {
		t.Fatalf("derive B: %v", err)
	}
	if !bytes.Equal(kA, kB) {
		t.Fatal("punch keys diverged between A and B")
	}
	if PunchHMAC128(kA, sid) != PunchHMAC128(kB, sid) {
		t.Fatal("punch HMAC diverged")
	}
}

func TestMutualTLS13PinningAndRevocation(t *testing.T) {
	exitID, _ := GenerateIdentity(0)
	clientID, _ := GenerateIdentity(0)
	strangerID, _ := GenerateIdentity(0)

	exitStore := NewTrustStore()
	_ = exitStore.Upsert(TrustedPeer{
		IKPub:              clientID.IKPub,
		EKPub:              clientID.EKPub,
		CanConnectAsClient: true,
	})

	exitTLS, err := BuildExitTLSConfig(exitID, exitStore)
	if err != nil {
		t.Fatalf("exit tls: %v", err)
	}

	handshake := func(cTLS, sTLS *tls.Config) (string, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return "", err
		}
		defer ln.Close()

		srvErr := make(chan error, 1)
		var verifiedID string
		go func() {
			sConn, err := ln.Accept()
			if err != nil {
				srvErr <- err
				return
			}
			defer sConn.Close()
			st := tls.Server(sConn, sTLS)
			if err := st.Handshake(); err != nil {
				srvErr <- err
				return
			}
			verifiedID, _ = VerifiedPeerID(st.ConnectionState())
			_, _ = st.Write([]byte("OK"))
			srvErr <- nil
		}()

		cConn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return "", err
		}
		defer cConn.Close()
		ct := tls.Client(cConn, cTLS)
		if err := ct.Handshake(); err != nil {
			<-srvErr
			return "", err
		}
		// Read server confirmation so TLS 1.3 post-handshake client-cert alerts are received!
		var ack [2]byte
		_, rErr := ct.Read(ack[:])
		sErr := <-srvErr
		if rErr != nil {
			return "", rErr
		}
		return verifiedID, sErr
	}

	// 1. Authorized trusted client -> succeeds & VerifiedPeerID matches.
	clientTLS, err := BuildClientTLSConfig(clientID, TrustedPeer{
		PeerID: exitID.PeerID,
		IKPub:  exitID.IKPub,
	})
	if err != nil {
		t.Fatalf("client tls: %v", err)
	}
	peerID, err := handshake(clientTLS, exitTLS)
	if err != nil || peerID != clientID.PeerID {
		t.Fatalf("expected authorized mTLS success, got peerID=%q err=%v", peerID, err)
	}

	// 2. Untrusted stranger -> rejected by Exit!
	strangerTLS, _ := BuildClientTLSConfig(strangerID, TrustedPeer{
		PeerID: exitID.PeerID,
		IKPub:  exitID.IKPub,
	})
	if _, err := handshake(strangerTLS, exitTLS); err == nil {
		t.Fatal("expected stranger to be rejected by Exit mTLS")
	}

	// 3. Wrong pinned Exit key (MITM) -> rejected by Client!
	mitmTLS, _ := BuildClientTLSConfig(clientID, TrustedPeer{
		PeerID: strangerID.PeerID,
		IKPub:  strangerID.IKPub,
	})
	if _, err := handshake(mitmTLS, exitTLS); err == nil {
		t.Fatal("expected MITM exit cert to be rejected by Client pin")
	}

	// 4. Revoked client -> rejected by Exit!
	exitStore.Revoke(clientID.PeerID)
	if _, err := handshake(clientTLS, exitTLS); err == nil {
		t.Fatal("expected revoked peer to be rejected by Exit mTLS")
	}

	// 5. Persisted revocation denylist works even for PeerIDs not present in peers map (post-restart).
	freshStore := NewTrustStore()
	freshStore.Revoke(strangerID.PeerID)
	if !freshStore.IsRevoked(strangerID.PeerID) {
		t.Fatal("expected unknown revoked peerID to be reported as revoked")
	}
}
