package admin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"telepat/coordinator/internal/hub"
	"telepat/coordinator/internal/protocol"
	"telepat/coordinator/internal/store"
)

// Server exposes a container-local Unix domain socket (mode 0600) for live
// invite creation and peer allowlist/revocation management with zero network exposure.
type Server struct {
	sockPath string
	store    *store.Store
	hub      *hub.Hub
	listener net.Listener
	httpSrv  *http.Server
}

type InviteCreateRequest struct {
	Label      string `json:"label"`
	TTLSeconds int64  `json:"ttl_seconds"`
}

type InviteCreateResponse struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
	Label     string `json:"label,omitempty"`
}

type PeerAddRequest struct {
	IKPub string `json:"ik_pub"`
	Label string `json:"label"`
}

type PeerRevokeRequest struct {
	PeerID string `json:"peer_id"`
}

// Start binds sockPath with 0600 permissions and serves admin commands.
func Start(sockPath string, st *store.Store, h *hub.Hub) (*Server, error) {
	if len(sockPath) >= 100 {
		return nil, fmt.Errorf("admin unix socket path too long (%d bytes, max 99): %q", len(sockPath), sockPath)
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, fmt.Errorf("create admin sock dir: %w", err)
	}
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen admin unix socket: %w", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod admin unix socket: %w", err)
	}

	s := &Server{
		sockPath: sockPath,
		store:    st,
		hub:      h,
		listener: ln,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /invites", s.handleCreateInvite)
	mux.HandleFunc("POST /peers", s.handleAddPeer)
	mux.HandleFunc("POST /peers/revoke", s.handleRevokePeer)
	mux.HandleFunc("GET /peers", s.handleListPeers)
	mux.HandleFunc("GET /peers/stats", s.handlePeerStats)

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		_ = s.httpSrv.Serve(ln)
	}()

	return s, nil
}

// Close shuts down the Unix socket admin server and removes the socket file.
func (s *Server) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	err := s.httpSrv.Shutdown(ctx)
	_ = os.Remove(s.sockPath)
	return err
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	var req InviteCreateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	token, rec, err := s.store.CreateInvite(req.Label, ttl)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, InviteCreateResponse{
		Token:     token,
		ExpiresAt: rec.ExpiresAt,
		Label:     rec.Label,
	})
}

func (s *Server) handleAddPeer(w http.ResponseWriter, r *http.Request) {
	var req PeerAddRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	ikBytes, err := protocol.DecodeB64Exact(req.IKPub, ed25519.PublicKeySize)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid ik_pub: "+err.Error())
		return
	}
	rec, err := s.store.AddPeer(ed25519.PublicKey(ikBytes), req.Label)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, store.ErrPeerAlreadyReg) {
			code = http.StatusConflict
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleRevokePeer(w http.ResponseWriter, r *http.Request) {
	var req PeerRevokeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if _, err := protocol.ValidatePeerID(req.PeerID); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid peer_id")
		return
	}
	if err := s.store.RevokePeer(req.PeerID); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, store.ErrPeerNotFound) {
			code = http.StatusNotFound
		}
		writeErr(w, code, err.Error())
		return
	}
	if s.hub != nil {
		s.hub.KickPeer(req.PeerID, hub.CloseRevoked, "peer revoked")
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "peer_id": req.PeerID})
}

func (s *Server) handleListPeers(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.ListPeers())
}

func (s *Server) handlePeerStats(w http.ResponseWriter, r *http.Request) {
	if s.hub == nil || s.hub.Stats() == nil {
		writeJSON(w, http.StatusOK, []protocol.PeerStatsSummary{})
		return
	}
	if single := r.URL.Query().Get("peer_id"); single != "" {
		if _, err := protocol.ValidatePeerID(single); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid peer_id")
			return
		}
		if _, ok := s.store.GetPeer(single); !ok {
			writeErr(w, http.StatusNotFound, "peer not found")
			return
		}
		writeJSON(w, http.StatusOK, []protocol.PeerStatsSummary{s.hub.Stats().GetPeerStats(single)})
		return
	}
	peers := s.store.ListPeers()
	ids := make([]string, 0, len(peers))
	for _, p := range peers {
		ids = append(ids, p.PeerID)
	}
	writeJSON(w, http.StatusOK, s.hub.Stats().GetPeersStats(ids))
}

// Client talks to a running daemon over Unix socket, falling back to direct store access if stopped.
type Client struct {
	sockPath  string
	storePath string
	httpCli   *http.Client
}

// NewClient constructs a CLI admin client.
func NewClient(sockPath, storePath string) *Client {
	return &Client{
		sockPath:  sockPath,
		storePath: storePath,
		httpCli: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", sockPath)
				},
			},
		},
	}
}

func (c *Client) daemonReachable() bool {
	conn, err := net.DialTimeout("unix", c.sockPath, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (c *Client) CreateInvite(label string, ttl time.Duration) (InviteCreateResponse, error) {
	if c.daemonReachable() {
		var out InviteCreateResponse
		err := c.doJSON(http.MethodPost, "http://unix/invites", InviteCreateRequest{
			Label:      label,
			TTLSeconds: int64(ttl.Seconds()),
		}, &out)
		return out, err
	}
	st, err := store.Open(c.storePath)
	if err != nil {
		return InviteCreateResponse{}, err
	}
	tok, rec, err := st.CreateInvite(label, ttl)
	if err != nil {
		return InviteCreateResponse{}, err
	}
	return InviteCreateResponse{Token: tok, ExpiresAt: rec.ExpiresAt, Label: rec.Label}, nil
}

func (c *Client) AddPeer(ikPubB64, label string) (store.PeerRecord, error) {
	if c.daemonReachable() {
		var out store.PeerRecord
		err := c.doJSON(http.MethodPost, "http://unix/peers", PeerAddRequest{
			IKPub: ikPubB64,
			Label: label,
		}, &out)
		return out, err
	}
	ikBytes, err := protocol.DecodeB64Exact(ikPubB64, ed25519.PublicKeySize)
	if err != nil {
		return store.PeerRecord{}, err
	}
	st, err := store.Open(c.storePath)
	if err != nil {
		return store.PeerRecord{}, err
	}
	return st.AddPeer(ed25519.PublicKey(ikBytes), label)
}

func (c *Client) RevokePeer(peerID string) error {
	if c.daemonReachable() {
		return c.doJSON(http.MethodPost, "http://unix/peers/revoke", PeerRevokeRequest{PeerID: peerID}, nil)
	}
	st, err := store.Open(c.storePath)
	if err != nil {
		return err
	}
	return st.RevokePeer(peerID)
}

func (c *Client) ListPeers() ([]store.PeerRecord, error) {
	if c.daemonReachable() {
		var out []store.PeerRecord
		err := c.doJSON(http.MethodGet, "http://unix/peers", nil, &out)
		return out, err
	}
	st, err := store.Open(c.storePath)
	if err != nil {
		return nil, err
	}
	return st.ListPeers(), nil
}

func (c *Client) PeerStats(peerID string) ([]protocol.PeerStatsSummary, error) {
	if !c.daemonReachable() {
		return nil, errors.New("coordinator daemon is not running")
	}
	url := "http://unix/peers/stats"
	if peerID != "" {
		url += "?peer_id=" + peerID
	}
	var out []protocol.PeerStatsSummary
	if err := c.doJSON(http.MethodGet, url, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) doJSON(method, url string, reqBody any, respOut any) error {
	var bodyReader *bytes.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&errResp)
		if errResp.Error != "" {
			return errors.New(errResp.Error)
		}
		return fmt.Errorf("admin request failed: %s", resp.Status)
	}
	if respOut != nil {
		return json.NewDecoder(resp.Body).Decode(respOut)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
