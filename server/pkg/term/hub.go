package term

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
)

type Info struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	ItemID string `json:"item_id"`
	Kind   string `json:"kind"`
	Host   string `json:"host"`
	URL    string `json:"url,omitempty"`
}

type Credentials struct {
	Host       string
	Port       int
	Username   string
	Password   string
	PrivateKey string
	Passphrase string
	Title      string
	ItemID     string
}

type Session struct {
	Info
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	stdout io.Reader
	mu     sync.Mutex
}

type Hub struct {
	mu       sync.Mutex
	sessions map[string]*Session
}

func NewHub() *Hub {
	return &Hub{sessions: map[string]*Session{}}
}

func (h *Hub) OpenSSH(cred Credentials) (Info, error) {
	if cred.Host == "" {
		return Info{}, fmt.Errorf("SSH host required")
	}
	if cred.Port == 0 {
		cred.Port = 22
	}
	if cred.Username == "" {
		return Info{}, fmt.Errorf("SSH username missing - unlock the vault so #%s can be resolved", cred.Title)
	}
	auth, err := sshAuthMethods(cred)
	if err != nil {
		return Info{}, err
	}
	if len(auth) == 0 {
		return Info{}, fmt.Errorf("no SSH password or private key")
	}
	cfg := &ssh.ClientConfig{
		User:            cred.Username,
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}
	addr := fmt.Sprintf("%s:%d", cred.Host, cred.Port)
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return Info{}, fmt.Errorf("ssh %s@%s: %w", cred.Username, addr, err)
	}
	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return Info{}, err
	}
	if err := sess.RequestPty("xterm-256color", 32, 120, ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return Info{}, fmt.Errorf("pty: %w", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return Info{}, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return Info{}, err
	}
	if err := sess.Shell(); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return Info{}, fmt.Errorf("shell: %w", err)
	}
	id := uuid.NewString()
	title := cred.Title
	if title == "" {
		title = cred.Username + "@" + cred.Host
	}
	s := &Session{
		Info:   Info{ID: id, Title: title, ItemID: cred.ItemID, Kind: "ssh", Host: addr},
		client: client, sess: sess, stdin: stdin, stdout: stdout,
	}
	h.mu.Lock()
	h.sessions[id] = s
	h.mu.Unlock()
	go func() {
		_ = sess.Wait()
		h.Close(id)
	}()
	return s.Info, nil
}

func (h *Hub) OpenWeb(title, itemID, rawURL string) (Info, error) {
	u, err := ParseWebURL(rawURL)
	if err != nil {
		return Info{}, err
	}
	id := uuid.NewString()
	if title == "" {
		title = u.Host
	}
	s := &Session{
		Info: Info{ID: id, Title: title, ItemID: itemID, Kind: "web", Host: u.Host, URL: u.String()},
	}
	h.mu.Lock()
	h.sessions[id] = s
	h.mu.Unlock()
	return s.Info, nil
}

func sshAuthMethods(cred Credentials) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if k := strings.TrimSpace(cred.PrivateKey); k != "" {
		signer, err := parseSigner(k, cred.Passphrase)
		if err != nil {
			return nil, fmt.Errorf("SSH private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if cred.Password != "" {
		methods = append(methods, ssh.Password(cred.Password))
		methods = append(methods, ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range questions {
				answers[i] = cred.Password
			}
			return answers, nil
		}))
	}
	return methods, nil
}

func parseSigner(priv, pass string) (ssh.Signer, error) {
	key := []byte(priv)
	signer, err := ssh.ParsePrivateKey(key)
	if err == nil {
		return signer, nil
	}
	if strings.TrimSpace(pass) != "" {
		return ssh.ParsePrivateKeyWithPassphrase(key, []byte(pass))
	}
	return nil, err
}

func (h *Hub) Get(id string) *Session {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[id]
}

func (h *Hub) GetInfo(id string) (Info, bool) {
	s := h.Get(id)
	if s == nil {
		return Info{}, false
	}
	return s.Info, true
}

func (h *Hub) List() []Info {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Info, 0, len(h.sessions))
	for _, s := range h.sessions {
		out = append(out, s.Info)
	}
	return out
}

func (h *Hub) Close(id string) error {
	h.mu.Lock()
	s := h.sessions[id]
	delete(h.sessions, id)
	h.mu.Unlock()
	if s == nil {
		return nil
	}
	if s.sess != nil {
		_ = s.sess.Close()
	}
	if s.client != nil {
		return s.client.Close()
	}
	return nil
}

func (s *Session) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stdin == nil {
		return 0, io.ErrClosedPipe
	}
	return s.stdin.Write(p)
}

func (s *Session) Resize(cols, rows int) error {
	if cols < 10 {
		cols = 80
	}
	if rows < 5 {
		rows = 24
	}
	return s.sess.WindowChange(rows, cols)
}
