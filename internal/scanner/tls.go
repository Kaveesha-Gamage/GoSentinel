package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/gosentinel/gosentinel/internal/config"
	"github.com/gosentinel/gosentinel/internal/models"
)

const expiringSoonDays = 30

// defaultTLSNotTested documents the honest boundaries of a single passive TLS
// handshake.
var defaultTLSNotTested = []string{
	"Full enumeration of all supported TLS protocol versions (only negotiated version observed)",
	"Full enumeration of all supported cipher suites (only negotiated cipher observed)",
	"Certificate revocation status (OCSP / CRL / OCSP Stapling)",
	"Active protocol vulnerability probing (e.g., Heartbleed, POODLE, BEAST, ROBOT)",
	"Certificate Transparency (CT) log verification",
}

// InspectTLS evaluates HTTPS availability, negotiates a standard verified TLS
// handshake first, and records certificate metadata and observed parameters.
//
// If the verified handshake fails due to a certificate validation error,
// GoSentinel records ChainVerified=false and the exact VerificationError, then
// performs a secondary read-only handshake solely to collect certificate
// metadata (issuer, subject, expiry, hostname mismatch) for reporting. An
// invalid certificate is never treated as valid.
func InspectTLS(ctx context.Context, rawURL string, cfg config.ScanConfig) models.TLSInfo {
	info := models.TLSInfo{
		Checked:    true,
		CheckedURL: rawURL,
		NotTested:  append([]string(nil), defaultTLSNotTested...),
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		info.VerificationError = fmt.Sprintf("invalid HTTPS URL: %v", err)
		return info
	}

	host := parsed.Hostname()
	if host == "" {
		info.VerificationError = "missing hostname for TLS inspection"
		return info
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = config.DefaultTimeout
	}

	// Step 1: Perform a strictly verified TLS handshake (default behavior).
	verifiedCfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS10, // Allow observing legacy servers.
		RootCAs:    cfg.RootCAs,
	}

	conn, err := dialTLS(ctx, addr, timeout, cfg.AllowPrivate, verifiedCfg)
	if err == nil {
		defer conn.Close()
		state := conn.ConnectionState()
		info.Available = true
		info.ChainVerified = true
		info.HostnameValid = true
		info.InspectionMode = "verified"
		populateFromState(&info, state, host, cfg.RootCAs, true)
		return info
	}

	// If the failure is a blocked address or network error (not a cert error),
	// HTTPS is unavailable or unreachable from this scanner.
	if errors.Is(err, ErrBlockedAddress) || !isCertificateOrVerifyError(err) {
		info.Available = false
		info.VerificationError = err.Error()
		return info
	}

	// Step 2: Verified handshake failed due to certificate/trust validation.
	// Never treat it as valid: keep ChainVerified=false and record the error.
	info.Available = true
	info.ChainVerified = false
	info.VerificationError = err.Error()
	info.InspectionMode = "verified-failed-metadata-only"

	// Secondary read-only handshake strictly to extract certificate metadata
	// and observed TLS protocol/cipher for an informative security report.
	metaCfg := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS10,
		InsecureSkipVerify: true, // Used ONLY for read-only metadata after verified handshake already failed.
	}
	metaConn, metaErr := dialTLS(ctx, addr, timeout, cfg.AllowPrivate, metaCfg)
	if metaErr != nil {
		return info
	}
	defer metaConn.Close()

	state := metaConn.ConnectionState()
	populateFromState(&info, state, host, cfg.RootCAs, false)
	return info
}

func dialTLS(ctx context.Context, addr string, timeout time.Duration, allowPrivate bool, tlsCfg *tls.Config) (*tls.Conn, error) {
	baseDial := SafeDialContext(timeout, allowPrivate)
	rawConn, err := baseDial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	// Ensure handshake respects the caller context deadline.
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(timeout))
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return tlsConn, nil
}

func populateFromState(info *models.TLSInfo, state tls.ConnectionState, host string, roots *x509.CertPool, alreadyVerified bool) {
	info.ObservedProtocol = tlsVersionName(state.Version)
	info.ObservedCipherSuite = tls.CipherSuiteName(state.CipherSuite)
	info.CipherInsecure = isCipherSuiteInsecure(state.CipherSuite)
	info.ALPNProtocol = state.NegotiatedProtocol

	if len(state.PeerCertificates) == 0 {
		return
	}

	leaf := state.PeerCertificates[0]
	now := time.Now().UTC()

	daysRemaining := int(math.Floor(leaf.NotAfter.Sub(now).Hours() / 24.0))
	expired := now.After(leaf.NotAfter)
	notYetValid := now.Before(leaf.NotBefore)
	expiringSoon := !expired && !notYetValid && daysRemaining <= expiringSoonDays

	info.SelfSigned = isSelfSigned(leaf)

	if alreadyVerified {
		info.HostnameValid = true
	} else {
		info.HostnameValid = leaf.VerifyHostname(host) == nil
		// Double-check whether chain verification failed due to expiry,
		// untrusted root, or hostname mismatch.
		intermediates := x509.NewCertPool()
		for _, c := range state.PeerCertificates[1:] {
			intermediates.AddCert(c)
		}
		_, vErr := leaf.Verify(x509.VerifyOptions{
			DNSName:       host,
			Roots:         roots,
			Intermediates: intermediates,
			CurrentTime:   now,
		})
		if vErr == nil {
			info.ChainVerified = true
			info.HostnameValid = true
		}
	}

	ipStrings := make([]string, 0, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		ipStrings = append(ipStrings, ip.String())
	}

	info.Certificate = &models.CertificateInfo{
		Subject:            leaf.Subject.String(),
		Issuer:             leaf.Issuer.String(),
		DNSNames:           append([]string(nil), leaf.DNSNames...),
		IPAddresses:        ipStrings,
		SerialNumber:       leaf.SerialNumber.Text(16),
		NotBefore:          leaf.NotBefore.UTC(),
		NotAfter:           leaf.NotAfter.UTC(),
		DaysRemaining:      daysRemaining,
		Expired:            expired,
		NotYetValid:        notYetValid,
		ExpiringSoon:       expiringSoon,
		SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: leaf.PublicKeyAlgorithm.String(),
		PublicKeyBits:      publicKeyBits(leaf),
		ChainLength:        len(state.PeerCertificates),
	}
}

func isCertificateOrVerifyError(err error) bool {
	var unknownAuth x509.UnknownAuthorityError
	var certInvalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var sysRootsErr x509.SystemRootsError
	var recordHeaderErr tls.RecordHeaderError

	if errors.As(err, &unknownAuth) ||
		errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &sysRootsErr) {
		return true
	}
	// If the peer spoke non-TLS (e.g., plaintext HTTP on an HTTPS port), it is
	// not a certificate error.
	if errors.As(err, &recordHeaderErr) {
		return false
	}

	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "x509:") ||
		strings.Contains(msg, "certificate") ||
		strings.Contains(msg, "unknown authority") ||
		strings.Contains(msg, "bad certificate")
}

func isSelfSigned(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if cert.Subject.String() != cert.Issuer.String() {
		return false
	}
	return cert.CheckSignatureFrom(cert) == nil
}

func publicKeyBits(cert *x509.Certificate) int {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return pub.N.BitLen()
	case *ecdsa.PublicKey:
		return pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		return 256
	default:
		return 0
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		if v == 0 {
			return "Unknown"
		}
		return fmt.Sprintf("0x%04x", v)
	}
}

func isCipherSuiteInsecure(id uint16) bool {
	for _, suite := range tls.InsecureCipherSuites() {
		if suite.ID == id {
			return true
		}
	}
	return false
}
