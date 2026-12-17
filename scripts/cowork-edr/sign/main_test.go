package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgpecdsa "github.com/ProtonMail/go-crypto/openpgp/ecdsa"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestDetachedSignatureWithExternalSigner(t *testing.T) {
	entity, err := openpgp.NewEntity("Internal test", "", "test@example.test", &packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP256})
	if err != nil {
		t.Fatal(err)
	}
	private := entity.PrivateKey.PrivateKey.(*pgpecdsa.PrivateKey)
	signer := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: private.X, Y: private.Y}, D: private.D}
	archive := []byte("synthetic archive bytes")
	signature, err := signArchive(entity, signer, archive, defaultSigDays)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openpgp.CheckDetachedSignature(openpgp.EntityList{entity}, bytes.NewReader(archive), bytes.NewReader(signature), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := openpgp.CheckDetachedSignature(openpgp.EntityList{entity}, bytes.NewReader(append(archive, '!')), bytes.NewReader(signature), nil); err == nil {
		t.Fatal("accepted changed archive")
	}
	p, err := packet.Read(bytes.NewReader(signature))
	if err != nil {
		t.Fatal(err)
	}
	sig := p.(*packet.Signature)
	if sig.Version != 4 || sig.PubKeyAlgo != packet.PubKeyAlgoECDSA || sig.SigType != packet.SigTypeBinary ||
		sig.SigLifetimeSecs == nil || *sig.SigLifetimeSecs != defaultSigDays*24*60*60 ||
		len(sig.Notations) != 0 || sig.PolicyURI != "" || sig.EmbeddedSignature != nil {
		t.Fatalf("unexpected signature constraints: %+v", sig)
	}
}

func TestSigLifetimeBoundsAndKeyExpiry(t *testing.T) {
	entity, err := openpgp.NewEntity("Short key", "", "short@example.test", &packet.Config{
		Algorithm:       packet.PubKeyAlgoECDSA,
		Curve:           packet.CurveNistP256,
		KeyLifetimeSecs: 60 * 24 * 60 * 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	private := entity.PrivateKey.PrivateKey.(*pgpecdsa.PrivateKey)
	signer := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: private.X, Y: private.Y}, D: private.D}
	archive := []byte("archive")

	if _, err := signArchive(entity, signer, archive, 0); err == nil {
		t.Fatal("expected error for 0-day signature")
	}
	if _, err := signArchive(entity, signer, archive, 731); err == nil {
		t.Fatal("expected error for >730-day signature")
	}
	if _, err := signArchive(entity, signer, archive, 60); err == nil {
		t.Fatal("expected error when signature outlives or equals signing key expiry")
	}
	if _, err := signArchive(entity, signer, archive, 30); err != nil {
		t.Fatalf("expected 30-day signature under 60-day key to succeed, got: %v", err)
	}
}

func TestVerifyArchive(t *testing.T) {
	entity, err := openpgp.NewEntity("Test", "", "test@example.test", &packet.Config{
		Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP256,
	})
	if err != nil {
		t.Fatal(err)
	}
	private := entity.PrivateKey.PrivateKey.(*pgpecdsa.PrivateKey)
	signer := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: private.X, Y: private.Y}, D: private.D}
	archive := []byte("signed archive")
	signature, err := signArchive(entity, signer, archive, 17)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	info, err := verifyArchive(entity, bytes.NewReader(archive), signature, now)
	if err != nil {
		t.Fatal(err)
	}
	if info.Fingerprint != fmt.Sprintf("%X", entity.PrimaryKey.Fingerprint) ||
		info.ArchiveSHA256 != fmt.Sprintf("%x", sha256.Sum256(archive)) ||
		info.ExpiresAt.Sub(info.SignedAt) != 17*24*time.Hour ||
		info.SignedAt.Location() != time.UTC || info.ExpiresAt.Location() != time.UTC {
		t.Fatalf("unexpected verification metadata: %+v", info)
	}
	t.Run("valid signature from a different key", func(t *testing.T) {
		other, err := openpgp.NewEntity("Other", "", "other@example.test", &packet.Config{
			Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP256,
		})
		if err != nil {
			t.Fatal(err)
		}
		if result, err := verifyArchive(other, bytes.NewReader(archive), signature, time.Now()); err == nil || result != nil {
			t.Fatal("accepted signature from a different key")
		}
	})
	var noExpiry bytes.Buffer
	config := &packet.Config{NonDeterministicSignaturesViaNotation: new(bool)}
	if err := openpgp.DetachSign(&noExpiry, entity, bytes.NewReader(archive), config); err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Clone(signature)
	corrupt[len(corrupt)-1] ^= 1
	for _, test := range []struct {
		name         string
		archive, sig []byte
		at           time.Time
	}{
		{"modified archive", []byte("changed"), signature, now},
		{"modified signature", archive, corrupt, now},
		{"truncated", archive, signature[:5], now},
		{"multiple", archive, bytes.Repeat(signature, 2), now},
		{"no expiry", archive, noExpiry.Bytes(), now},
		{"expired", archive, signature, info.ExpiresAt},
		{"future", archive, signature, info.SignedAt.Add(-time.Second)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if result, err := verifyArchive(entity, bytes.NewReader(test.archive), test.sig, test.at); err == nil || result != nil {
				t.Fatal("accepted invalid signature")
			}
		})
	}
}

func requireFormatRejection(t *testing.T, entity *openpgp.Entity, archive, signature []byte) {
	t.Helper()
	if _, _, err := openpgp.VerifyDetachedSignatureAndHash(openpgp.EntityList{entity},
		bytes.NewReader(archive), bytes.NewReader(signature), []crypto.Hash{crypto.SHA256}, nil); err != nil {
		t.Fatalf("expected a cryptographically valid signature: %v", err)
	}
	if result, err := verifyArchive(entity, bytes.NewReader(archive), signature, time.Now()); err == nil || result != nil {
		t.Fatal("accepted a forbidden signature format")
	}
}

func TestVerifyArchiveRejectsOtherVersionsAndAlgorithms(t *testing.T) {
	for name, config := range map[string]*packet.Config{
		"v6 ECDSA": {Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP256, V6Keys: true},
		"v4 EdDSA": {Algorithm: packet.PubKeyAlgoEdDSA, Curve: packet.Curve25519},
	} {
		t.Run(name, func(t *testing.T) {
			entity, err := openpgp.NewEntity("Test", "", "test@example.test", config)
			if err != nil {
				t.Fatal(err)
			}
			archive := []byte("signed archive")
			var encoded bytes.Buffer
			config.SigLifetimeSecs = 86400
			config.NonDeterministicSignaturesViaNotation = new(bool)
			if err := openpgp.DetachSign(&encoded, entity, bytes.NewReader(archive), config); err != nil {
				t.Fatal(err)
			}
			requireFormatRejection(t, entity, archive, encoded.Bytes())
		})
	}
}

func TestVerifyArchiveRejectsForbiddenSubpackets(t *testing.T) {
	entity, err := openpgp.NewEntity("Test", "", "test@example.test", &packet.Config{
		Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP256,
	})
	if err != nil {
		t.Fatal(err)
	}
	archive := []byte("signed archive")
	now := time.Now().UTC()
	config := &packet.Config{NonDeterministicSignaturesViaNotation: new(bool)}
	sign := func(t *testing.T, sig *packet.Signature) {
		t.Helper()
		sig.PubKeyAlgo = packet.PubKeyAlgoECDSA
		sig.Hash = crypto.SHA256
		sig.CreationTime = now
		sig.IssuerKeyId = &entity.PrimaryKey.KeyId
		sig.SigLifetimeSecs = new(uint32(86400))
		h := sha256.New()
		h.Write(archive)
		if err := sig.Sign(h, entity.PrivateKey, config); err != nil {
			t.Fatal(err)
		}
	}
	embedded := &packet.Signature{SigType: packet.SigTypePrimaryKeyBinding}
	sign(t, embedded)
	for name, sig := range map[string]*packet.Signature{
		"notation":     {Notations: []*packet.Notation{{Name: "test@example.test", Value: []byte("test")}}},
		"policy URI":   {PolicyURI: "https://example.test/policy"},
		"embedded sig": {EmbeddedSignature: embedded},
	} {
		t.Run(name, func(t *testing.T) {
			sig.SigType = packet.SigTypeBinary
			sign(t, sig)
			var encoded bytes.Buffer
			if err := sig.Serialize(&encoded); err != nil {
				t.Fatal(err)
			}
			requireFormatRejection(t, entity, archive, encoded.Bytes())
		})
	}
}

func TestBoundedReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input")
	for _, limit := range []int{maxPublicKeyBytes, maxSignatureBytes} {
		if err := os.WriteFile(path, make([]byte, limit), 0600); err != nil {
			t.Fatal(err)
		}
		if data, err := readBoundedFile(path, int64(limit)); err != nil || len(data) != limit {
			t.Fatalf("read at limit %d: %d bytes, %v", limit, len(data), err)
		}
		if err := os.WriteFile(path, make([]byte, limit+1), 0600); err != nil {
			t.Fatal(err)
		}
		var err error
		if limit == maxPublicKeyBytes {
			_, err = approvedKey(path)
		} else {
			err = verify([]string{"--public-key", "../approved-public-key.asc", "--archive", "unused", "--signature", path}, &bytes.Buffer{})
		}
		if err == nil || err.Error() != fmt.Sprintf("%s exceeds %d bytes", path, limit) {
			t.Fatalf("expected size rejection at %d bytes, got %v", limit+1, err)
		}
	}
}

func TestVerifyCommandRejectsUnapprovedKey(t *testing.T) {
	entity, err := openpgp.NewEntity("Unapproved", "", "test@example.test", &packet.Config{
		Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP256,
	})
	if err != nil {
		t.Fatal(err)
	}
	var key bytes.Buffer
	writer, err := armor.Encode(&key, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := entity.Serialize(writer); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "public.asc")
	if err := os.WriteFile(path, key.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = verify([]string{"--public-key", path, "--archive", "unused", "--signature", "unused"}, &out)
	if err == nil || err.Error() != "public key does not match Anthropic-approved fingerprint" || out.Len() != 0 {
		t.Fatalf("expected fingerprint rejection without output, got %v, %q", err, out.String())
	}
	if _, err := approvedKey("../approved-public-key.asc"); err != nil {
		t.Fatal(err)
	}
	if err := verify([]string{"--archive", "unused"}, &out); err == nil {
		t.Fatal("accepted missing signature and key")
	}
}
