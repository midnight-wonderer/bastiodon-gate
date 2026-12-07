package warp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/Diniboy1123/usque/models"
	"github.com/midnight-wonderer/bastiodon-gate/core"
)

func testCredentials(t *testing.T, zt bool) core.Credentials {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})

	return core.Credentials{
		PrivateKey:     base64.StdEncoding.EncodeToString(privBytes),
		EndpointV4:     "162.159.197.4",
		EndpointV6:     "2606:4700:d0::a29f:c504",
		EndpointPubKey: string(pubPEM),
		ID:             "dev-test",
		AccessToken:    "tok-test",
		IPv4:           "100.96.0.2",
		IPv6:           "fd01::2",
		ZeroTrust:      zt,
	}
}

func TestNewTunnelAndSNISelection(t *testing.T) {
	credsZT := testCredentials(t, true)
	settings := core.DefaultSettings()
	tun, err := NewTunnel(credsZT, settings, nil)
	if err != nil {
		t.Fatalf("NewTunnel ZT failed: %v", err)
	}
	if tun.tlsConfig.ServerName != zeroTrustSNI {
		t.Fatalf("expected SNI %q, got %q", zeroTrustSNI, tun.tlsConfig.ServerName)
	}
	if tun.endpoint.String() != "162.159.197.4:443" {
		t.Fatalf("unexpected endpoint %s", tun.endpoint.String())
	}
	_ = tun.tunDev.Close()

	credsConsumer := testCredentials(t, false)
	settings.Tunnel.EndpointIPv6 = true
	settings.Tunnel.ConnectPort = 8443
	tun2, err := NewTunnel(credsConsumer, settings, nil)
	if err != nil {
		t.Fatalf("NewTunnel consumer failed: %v", err)
	}
	if tun2.tlsConfig.ServerName != consumerSNI {
		t.Fatalf("expected SNI %q, got %q", consumerSNI, tun2.tlsConfig.ServerName)
	}
	if tun2.endpoint.String() != "[2606:4700:d0::a29f:c504]:8443" {
		t.Fatalf("unexpected IPv6 endpoint %s", tun2.endpoint.String())
	}
	_ = tun2.tunDev.Close()
}

func TestStripEndpointPortAndFormatEnrollError(t *testing.T) {
	cases := map[string]string{
		"162.159.197.4:0":           "162.159.197.4",
		"[2606:4700:d0::1]:0":       "2606:4700:d0::1",
		"162.159.197.4":             "162.159.197.4",
		"[2606:4700:d0::1]":         "2606:4700:d0::1",
	}
	for in, want := range cases {
		got, err := stripEndpointPort(in)
		if err != nil || got != want {
			t.Fatalf("stripEndpointPort(%q) = (%q, %v), want %q", in, got, err, want)
		}
	}

	apiErr := &models.APIError{
		Errors: []models.ErrorInfo{{Code: 1001, Message: models.InvalidPublicKey}},
	}
	err := formatEnrollError("enroll", errors.New("400"), apiErr)
	if !errors.Is(err, core.ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey, got %v", err)
	}
}
