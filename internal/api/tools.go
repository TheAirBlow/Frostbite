package api

import (
	"net/http"
	"strconv"

	"frostbite/internal/hub"
	"frostbite/internal/keys"
	"frostbite/internal/link"
	"frostbite/internal/spec"
	"frostbite/internal/tunnel"
)

// registerTools registers the small helpers the UI uses while filling forms.
func (s *Server) registerTools(mux authMux) {
	mux.Node("POST /tools/keys", nil, s.genKeys)
	mux.Node("POST /tools/parse-link", nil, s.parseLink)
	mux.Node("POST /tools/test-reality", daemonInBody, s.testReality)
	mux.Node("POST /tools/turnable-mtu", nil, s.turnableMTU)
}

// genKeys generates a secret of the requested kind.
func (s *Server) genKeys(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Type    string `json:"type"`
		Method  string `json:"method"`
		Private string `json:"private"`
	}
	if err := decode(r, &req); err != nil {
		badRequest(w, err.Error())
		return
	}

	var (
		out any
		err error
	)
	switch req.Type {
	case "reality":
		if req.Private != "" {
			var pub string
			pub, err = keys.RealityPublic(req.Private)
			out = keys.Pair{Private: req.Private, Public: pub}
		} else {
			out, err = keys.Reality()
		}
	case "wireguard":
		out, err = keys.WireGuard()
	case "turnable":
		out, err = keys.Turnable()
	case "ss2022":
		var k string
		k, err = keys.SS2022(req.Method)
		out = map[string]string{"key": k}
	case "vless_encryption":
		var d, e string
		d, e, err = keys.VLESSEncryption()
		out = map[string]string{"decryption": d, "encryption": e}
	case "mldsa65":
		var seed, verify string
		seed, verify, err = keys.MLDSA65()
		out = map[string]string{"seed": seed, "verify": verify}
	case "short_id":
		var id string
		id, err = keys.ShortID(4)
		out = map[string]string{"short_id": id}
	case "uuid":
		out = map[string]string{"uuid": keys.UUID()}
	case "password":
		var t string
		t, err = keys.Token(18)
		out = map[string]string{"password": t}
	default:
		badRequest(w, "unknown key type")
		return
	}
	if err != nil {
		badRequest(w, err.Error())
		return
	}
	ok(w, out)
}

// parseLink turns a pasted share link into an upstream, so the UI can show what it understood.
func (s *Server) parseLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Link string `json:"link"`
	}
	if err := decode(r, &req); err != nil {
		badRequest(w, err.Error())
		return
	}
	up, err := parseUpstreamLink(req.Link)
	if err != nil {
		badRequest(w, err.Error())
		return
	}
	up.Password, up.UUID = mask(up.Password), mask(up.UUID)
	ok(w, up)
}

// mask hides most of a secret in previews.
func mask(s string) string {
	if len(s) <= 6 {
		return s
	}
	return s[:3] + "…" + s[len(s)-3:]
}

// testReality asks a node whether it can complete a TLS 1.3 handshake with a REALITY target.
func (s *Server) testReality(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DaemonID int64  `json:"daemon_id"`
		Dest     string `json:"dest"`
		SNI      string `json:"sni"`
		XVer     int    `json:"xver"`
	}
	if err := decode(r, &req); err != nil || req.Dest == "" {
		badRequest(w, "dest is required")
		return
	}
	args := map[string]string{"dest": req.Dest, "sni": req.SNI}
	if req.XVer == 1 || req.XVer == 2 {
		args["xver"] = strconv.Itoa(req.XVer)
	}
	res, err := s.Hub.Command(r.Context(), req.DaemonID, link.CmdTestReality, args)
	switch err {
	case nil:
		ok(w, res)
	case hub.ErrOffline:
		conflict(w, "the daemon is offline")
	default:
		fail(w, http.StatusGatewayTimeout, "timeout", err.Error())
	}
}

// turnableMTU computes the safe UDP and WireGuard MTUs for a Turnable server configuration.
func (s *Server) turnableMTU(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Options spec.Options `json:"options"`
		LinkMTU int          `json:"link_mtu"`
	}
	if err := decode(r, &req); err != nil {
		badRequest(w, err.Error())
		return
	}
	res, err := tunnel.CalculateMTU(req.Options, req.LinkMTU)
	if err != nil {
		badRequest(w, err.Error())
		return
	}
	ok(w, res)
}
