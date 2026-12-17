package coworksensor

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const (
	maxEnrollFileBytes  = 32 * 1024
	maxTokenBytes       = 4096
	maxHostRefBytes     = 256
	credentialsFileName = "credentials.json"
	installIDFileName   = "installation-id"
)

// Anthropic Partner Guide §3.3(9a): 1..256 chars, starting with a letter or digit.
var hostRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:=,-]{0,255}$`)

// EnrollConfig is loaded once at startup from /etc/kontext-cowork/enroll.json
// (copied by install.sh from COWORK_EDR_INTEGRATION_CONFIG_FILE).
type EnrollConfig struct {
	CloudURL          string `json:"cloud_url"`
	EnrolmentToken    string `json:"enrolment_token"`
	AllowHTTPLoopback bool   `json:"allow_http_loopback,omitempty"`
}

// TokenSHA256 returns the lowercase hex SHA-256 digest of the enrolment token.
func (c EnrollConfig) TokenSHA256() string {
	sum := sha256.Sum256([]byte(c.EnrolmentToken))
	return hex.EncodeToString(sum[:])
}

// Validate enforces strict HTTPS origin and bounded token rules.
func (c EnrollConfig) Validate() error {
	if err := validateCloudURL(c.CloudURL, c.AllowHTTPLoopback); err != nil {
		return err
	}
	if c.EnrolmentToken == "" || len(c.EnrolmentToken) > maxTokenBytes {
		return errors.New("enrolment_token must be non-empty and at most 4096 bytes")
	}
	if strings.ContainsAny(c.EnrolmentToken, " \t\r\n") {
		return errors.New("enrolment_token must not contain whitespace")
	}
	return nil
}

// Credentials holds the per-VM secret persisted across reboots in StateDir.
type Credentials struct {
	InstallationID       string `json:"installation_id"`
	ClientSecret         string `json:"client_secret"`
	CloudURL             string `json:"cloud_url"`
	EnrolmentTokenSHA256 string `json:"enrolment_token_sha256"`
	ExpiresAt            string `json:"expires_at,omitempty"`
}

// Validate checks stored per-VM credentials before use.
func (c Credentials) Validate(allowHTTPLoopback bool) error {
	if !ValidateInstallationID(c.InstallationID) {
		return errors.New("stored installation_id is invalid")
	}
	if c.ClientSecret == "" || len(c.ClientSecret) > maxTokenBytes || strings.ContainsAny(c.ClientSecret, " \t\r\n") {
		return errors.New("stored client_secret is invalid")
	}
	if err := validateCloudURL(c.CloudURL, allowHTTPLoopback); err != nil {
		return err
	}
	return nil
}

// LoadEnrollConfig strictly reads a private regular JSON file (mode 0600, non-symlink).
func LoadEnrollConfig(path string) (EnrollConfig, error) {
	data, err := readPrivateRegularFile(path, maxEnrollFileBytes)
	if err != nil {
		return EnrollConfig{}, fmt.Errorf("read enroll config: %w", err)
	}
	var cfg EnrollConfig
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return EnrollConfig{}, fmt.Errorf("decode enroll config: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return EnrollConfig{}, errors.New("enroll config must contain a single JSON object")
	}
	cfg.CloudURL = strings.TrimRight(strings.TrimSpace(cfg.CloudURL), "/")
	cfg.EnrolmentToken = strings.TrimSpace(cfg.EnrolmentToken)
	if err := cfg.Validate(); err != nil {
		return EnrollConfig{}, err
	}
	return cfg, nil
}

// LoadHostRef reads an optional opaque host identifier file (from
// COWORK_EDR_INTEGRATION_ARGS). Missing or empty files return ("", nil).
func LoadHostRef(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("stat host_ref: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("host_ref %s must be a regular file", path)
	}
	if info.Size() > maxHostRefBytes+16 {
		return "", fmt.Errorf("host_ref %s exceeds maximum size", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read host_ref: %w", err)
	}
	ref := strings.TrimSpace(string(raw))
	if ref == "" {
		return "", nil
	}
	if !hostRefPattern.MatchString(ref) {
		return "", errors.New("host_ref contains characters outside Anthropic allowed args charset")
	}
	return ref, nil
}

// Host attribution is optional. Invalid hints must not prevent telemetry collection.
func loadOptionalHostRef(path string, log io.Writer) string {
	ref, err := LoadHostRef(path)
	if err != nil {
		fmt.Fprintf(log, "cowork-sensor: warning: ignoring optional host-ref (%v)\n", err)
		return ""
	}
	return ref
}

// LoadCredentials reads persisted VM credentials from StateDir.
// Returns (Credentials{}, false, nil) if the VM has not enrolled yet.
func LoadCredentials(stateDir string, allowHTTPLoopback bool) (Credentials, bool, error) {
	path := filepath.Join(stateDir, credentialsFileName)
	data, err := readPrivateRegularFile(path, maxEnrollFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Credentials{}, false, nil
		}
		return Credentials{}, false, err
	}
	var creds Credentials
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&creds); err != nil {
		return Credentials{}, false, fmt.Errorf("decode credentials: %w", err)
	}
	if err := creds.Validate(allowHTTPLoopback); err != nil {
		return Credentials{}, false, err
	}
	return creds, true, nil
}

// SaveCredentials atomically writes credentials.json (0600) inside stateDir
// without touching /tmp or /var/tmp.
func SaveCredentials(stateDir string, creds Credentials) error {
	payload, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	return writeFileAtomicPrivate(stateDir, credentialsFileName, payload)
}

// LoadOrCreateInstallationID returns a stable per-VM ins_ identifier stored in
// stateDir so enrolment retries after network drops never allocate extra slots.
func LoadOrCreateInstallationID(stateDir string) (string, error) {
	path := filepath.Join(stateDir, installIDFileName)
	if data, err := readPrivateRegularFile(path, 128); err == nil {
		id := strings.TrimSpace(string(data))
		if ValidateInstallationID(id) {
			return id, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read installation-id: %w", err)
	}

	id, err := GenerateInstallationID()
	if err != nil {
		return "", err
	}
	if err := writeFileAtomicPrivate(stateDir, installIDFileName, []byte(id+"\n")); err != nil {
		return "", fmt.Errorf("persist installation-id: %w", err)
	}
	return id, nil
}

// GenerateInstallationID produces an ins_ + 32-char base64url identifier (24 random bytes).
func GenerateInstallationID() (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "ins_" + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// ValidateInstallationID checks the ins_ + 32-char base64url format.
func ValidateInstallationID(id string) bool {
	if !strings.HasPrefix(id, "ins_") {
		return false
	}
	encoded := strings.TrimPrefix(id, "ins_")
	if len(encoded) != 32 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	return err == nil && len(decoded) == 24
}

// NewBootRunID builds "<kernel_boot_id>:<8-hex-random>" so retries inside one
// sensor process reuse identical (boot_id, seq) keys while restarts mid-boot
// never collide with earlier sequence numbers.
func NewBootRunID() string {
	boot := "unknown-boot"
	if data, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		if trimmed := strings.TrimSpace(string(data)); trimmed != "" {
			boot = trimmed
		}
	}
	var suffix [4]byte
	_, _ = rand.Read(suffix[:])
	return boot + ":" + hex.EncodeToString(suffix[:])
}

func validateCloudURL(raw string, allowHTTPLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("cloud_url must be an origin URL without path, query, or userinfo")
	}
	if u.Scheme == "https" {
		return nil
	}
	if allowHTTPLoopback && u.Scheme == "http" && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return errors.New("cloud_url must use https")
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func readPrivateRegularFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must not be accessible to group or others (mode %#o)", path, info.Mode().Perm())
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%s exceeds max size %d bytes", path, maxBytes)
	}
	return os.ReadFile(path)
}

func writeFileAtomicPrivate(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, filepath.Join(dir, name)); err != nil {
		return err
	}
	cleanup = false
	return nil
}
