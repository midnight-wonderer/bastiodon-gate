package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/models"
	"github.com/midnight-wonderer/bastiodon-gate/core"
)

// Registrar implements core.Registrar using github.com/Diniboy1123/usque/api.
type Registrar struct{}

// NewRegistrar creates a Cloudflare WARP / Zero Trust registrar.
func NewRegistrar() *Registrar {
	return &Registrar{}
}

// Register creates a new WARP device account and enrolls a fresh ECDSA P-256 MASQUE key.
func (r *Registrar) Register(_ context.Context, opts core.RegisterOptions) (core.Credentials, error) {
	model := opts.Model
	if model == "" {
		model = defaultModel
	}
	locale := opts.Locale
	if locale == "" {
		locale = defaultLocale
	}

	accountData, err := api.Register(model, locale, opts.JWT, opts.AcceptTOS)
	if err != nil {
		return core.Credentials{}, fmt.Errorf("warp register: %w", err)
	}

	privBytes, pubBytes, err := generateECKeyPair()
	if err != nil {
		return core.Credentials{}, fmt.Errorf("generate EC key pair: %w", err)
	}

	updated, apiErr, err := api.EnrollKey(accountData, pubBytes, opts.DeviceName)
	if err != nil {
		return core.Credentials{}, formatEnrollError("enroll device key", err, apiErr)
	}

	zeroTrust := opts.JWT != "" || isZeroTrustAccount(accountData) || isZeroTrustAccount(updated)
	return credentialsFromAccount(updated, privBytes, accountData.Token, defaultH2V4, "", zeroTrust)
}

// Enroll updates an existing device registration with its current or regenerated keypair.
func (r *Registrar) Enroll(_ context.Context, creds core.Credentials, opts core.EnrollOptions) (core.Credentials, error) {
	var (
		privBytes []byte
		pubBytes  []byte
		err       error
	)

	if opts.RegenerateKey {
		privBytes, pubBytes, err = generateECKeyPair()
		if err != nil {
			return core.Credentials{}, fmt.Errorf("generate EC key pair: %w", err)
		}
	} else {
		privKey, err := parsePrivateKey(creds.PrivateKey)
		if err != nil {
			return core.Credentials{}, err
		}
		privBytes, err = x509.MarshalECPrivateKey(privKey)
		if err != nil {
			return core.Credentials{}, fmt.Errorf("marshal private key: %w", err)
		}
		pubBytes, err = x509.MarshalPKIXPublicKey(&privKey.PublicKey)
		if err != nil {
			return core.Credentials{}, fmt.Errorf("marshal public key: %w", err)
		}
	}

	accountIn := models.AccountData{
		ID:    creds.ID,
		Token: creds.AccessToken,
	}
	updated, apiErr, err := api.EnrollKey(accountIn, pubBytes, opts.DeviceName)
	if err != nil {
		return core.Credentials{}, formatEnrollError("enroll key", err, apiErr)
	}

	zeroTrust := isZeroTrustAccount(updated)
	if !zeroTrust && updated.Account.AccountType == "" {
		zeroTrust = creds.ZeroTrust
	}
	h2v4 := creds.EndpointH2V4
	if h2v4 == "" {
		h2v4 = defaultH2V4
	}
	return credentialsFromAccount(updated, privBytes, creds.AccessToken, h2v4, creds.EndpointH2V6, zeroTrust)
}

func formatEnrollError(op string, err error, apiErr *models.APIError) error {
	if apiErr != nil {
		if apiErr.HasErrorMessage(models.InvalidPublicKey) {
			return fmt.Errorf("%w: %s", core.ErrInvalidPublicKey, apiErr.ErrorsAsString("; "))
		}
		for _, item := range apiErr.Errors {
			if item.Code == 1001 {
				return fmt.Errorf("%w: %s", core.ErrInvalidPublicKey, apiErr.ErrorsAsString("; "))
			}
		}
		if msg := apiErr.ErrorsAsString("; "); msg != "" {
			return fmt.Errorf("%s: %w (%s)", op, err, msg)
		}
	}
	return fmt.Errorf("%s: %w", op, err)
}

func credentialsFromAccount(account models.AccountData, privBytes []byte, token, h2v4, h2v6 string, zeroTrust bool) (core.Credentials, error) {
	if len(account.Config.Peers) == 0 {
		return core.Credentials{}, errors.New("cloudlfare response missing peer configuration")
	}
	peer := account.Config.Peers[0]

	epV4, err := stripEndpointPort(peer.Endpoint.V4)
	if err != nil {
		return core.Credentials{}, fmt.Errorf("parse endpoint_v4 %q: %w", peer.Endpoint.V4, err)
	}
	epV6, err := stripEndpointPort(peer.Endpoint.V6)
	if err != nil {
		return core.Credentials{}, fmt.Errorf("parse endpoint_v6 %q: %w", peer.Endpoint.V6, err)
	}

	return core.Credentials{
		PrivateKey:     base64.StdEncoding.EncodeToString(privBytes),
		EndpointV4:     epV4,
		EndpointV6:     epV6,
		EndpointH2V4:   h2v4,
		EndpointH2V6:   h2v6,
		EndpointPubKey: peer.PublicKey,
		ID:             account.ID,
		AccessToken:    token,
		IPv4:           account.Config.Interface.Addresses.V4,
		IPv6:           account.Config.Interface.Addresses.V6,
		ZeroTrust:      zeroTrust,
	}, nil
}

func stripEndpointPort(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return ap.Addr().String(), nil
	}
	if addr, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil {
		return addr.String(), nil
	}
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		return "", err
	}
	return strings.Trim(host, "[]"), nil
}

func isZeroTrustAccount(a models.AccountData) bool {
	return strings.EqualFold(a.Account.AccountType, "team") ||
		a.Account.Organization != "" ||
		a.Account.Managed != ""
}

func generateECKeyPair() ([]byte, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	privBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	pubBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	return privBytes, pubBytes, nil
}
