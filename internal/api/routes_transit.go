package api

import (
	"encoding/base64"
	"errors"
	"time"

	"github.com/gokulraj0906/openvaults/internal/auth"
	"github.com/gokulraj0906/openvaults/internal/engines/transit"
	"github.com/gokulraj0906/openvaults/internal/policy"
	"github.com/gokulraj0906/openvaults/internal/vcrypto"
)

const maxBatch = 1000

func (s *Server) routesTransit() {
	h := func(pattern string, perm permFunc, fn handlerFunc) {
		s.handle(route{pattern: pattern, auth: true, unsealed: true, perm: perm, h: fn})
	}
	nameSuffix := func(prefix, suffix, capability string) permFunc {
		return func(rc *reqCtx) (string, string, bool, error) {
			return prefix + rc.r.PathValue("name") + suffix, capability, false, nil
		}
	}
	h("GET /v1/transit/keys", static("transit/keys", policy.List, false), s.transitList)
	h("LIST /v1/transit/keys", static("transit/keys", policy.List, false), s.transitList)
	h("POST /v1/transit/keys/{name}", nameSuffix("transit/keys/", "", policy.Create), s.transitCreate)
	h("GET /v1/transit/keys/{name}", nameSuffix("transit/keys/", "", policy.Read), func(rc *reqCtx) (any, error) {
		return s.core.Transit.ReadKey(rc.ctx, rc.r.PathValue("name"))
	})
	h("DELETE /v1/transit/keys/{name}", nameSuffix("transit/keys/", "", policy.Delete), func(rc *reqCtx) (any, error) {
		return nil, s.core.Transit.DeleteKey(rc.ctx, rc.r.PathValue("name"))
	})
	h("POST /v1/transit/keys/{name}/rotate", nameSuffix("transit/keys/", "/rotate", policy.Update), func(rc *reqCtx) (any, error) {
		return s.core.Transit.Rotate(rc.ctx, rc.r.PathValue("name"))
	})
	h("POST /v1/transit/keys/{name}/config", nameSuffix("transit/keys/", "/config", policy.Update), func(rc *reqCtx) (any, error) {
		var req transit.KeyConfig
		if err := decode(rc, &req); err != nil {
			return nil, err
		}
		ki, err := s.core.Transit.Configure(rc.ctx, rc.r.PathValue("name"), req, auth.ParseTTL)
		return ki, invalid(err)
	})
	h("POST /v1/transit/encrypt/{name}", nameSuffix("transit/encrypt/", "", policy.Update), s.transitEncrypt)
	h("POST /v1/transit/decrypt/{name}", nameSuffix("transit/decrypt/", "", policy.Update), s.transitDecrypt)
	h("POST /v1/transit/rewrap/{name}", nameSuffix("transit/rewrap/", "", policy.Update), s.transitRewrap)
	h("POST /v1/transit/datakey/{name}", nameSuffix("transit/datakey/", "", policy.Update), s.transitDataKey)
	h("POST /v1/transit/sign/{name}", nameSuffix("transit/sign/", "", policy.Update), s.transitSign)
	h("POST /v1/transit/verify/{name}", nameSuffix("transit/verify/", "", policy.Update), s.transitVerify)
	h("POST /v1/transit/hmac/{name}", nameSuffix("transit/hmac/", "", policy.Update), s.transitHMAC)
}

func b64(field, s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, badRequest("%s must be base64-encoded", field)
	}
	return b, nil
}

func (s *Server) transitList(rc *reqCtx) (any, error) {
	keys, err := s.core.Transit.ListKeys(rc.ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{"keys": keys, "supported_types": transit.KeyTypes}, nil
}

func (s *Server) transitCreate(rc *reqCtx) (any, error) {
	var req struct {
		Type             string   `json:"type"`
		AutoRotatePeriod duration `json:"auto_rotate_period"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	name := rc.r.PathValue("name")
	if !transit.ValidName(name) {
		return nil, badRequest("invalid key name (letters, digits, _ . -, max 128)")
	}
	if d := time.Duration(req.AutoRotatePeriod); d != 0 && d < time.Hour {
		return nil, badRequest("auto_rotate_period must be 0 (off) or at least 1h")
	}
	ki, err := s.core.Transit.CreateKey(rc.ctx, name, req.Type, time.Duration(req.AutoRotatePeriod))
	return ki, invalid(err)
}

type batchItem struct {
	Plaintext  string `json:"plaintext,omitempty"`
	Ciphertext string `json:"ciphertext,omitempty"`
	Context    string `json:"context,omitempty"`
}

type batchResult struct {
	Ciphertext string `json:"ciphertext,omitempty"`
	Plaintext  string `json:"plaintext,omitempty"`
	KeyVersion int    `json:"key_version,omitempty"`
	Error      string `json:"error,omitempty"`
}

type cryptReq struct {
	batchItem
	BatchInput []batchItem `json:"batch_input"`
}

func (s *Server) runBatch(rc *reqCtx, fn func(it batchItem) (batchResult, error)) (any, error) {
	var req cryptReq
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	if len(req.BatchInput) == 0 {
		res, err := fn(req.batchItem)
		if err != nil {
			return nil, err
		}
		return res, nil
	}
	if len(req.BatchInput) > maxBatch {
		return nil, badRequest("batch_input is limited to %d items", maxBatch)
	}
	out := make([]batchResult, len(req.BatchInput))
	for i, it := range req.BatchInput {
		res, err := fn(it)
		if err != nil {
			_, msg := statusFor(err)
			var ae *apiError
			if errors.As(err, &ae) {
				msg = ae.msg
			}
			res = batchResult{Error: msg}
		}
		out[i] = res
	}
	return map[string]any{"batch_results": out}, nil
}

func (s *Server) transitEncrypt(rc *reqCtx) (any, error) {
	name := rc.r.PathValue("name")
	return s.runBatch(rc, func(it batchItem) (batchResult, error) {
		pt, err := b64("plaintext", it.Plaintext)
		if err != nil {
			return batchResult{}, err
		}
		cx, err := b64("context", it.Context)
		if err != nil {
			return batchResult{}, err
		}
		ct, v, err := s.core.Transit.Encrypt(rc.ctx, name, pt, cx)
		vcrypto.Zero(pt)
		return batchResult{Ciphertext: ct, KeyVersion: v}, err
	})
}

func (s *Server) transitDecrypt(rc *reqCtx) (any, error) {
	name := rc.r.PathValue("name")
	return s.runBatch(rc, func(it batchItem) (batchResult, error) {
		if it.Ciphertext == "" {
			return batchResult{}, badRequest("ciphertext is required")
		}
		cx, err := b64("context", it.Context)
		if err != nil {
			return batchResult{}, err
		}
		pt, err := s.core.Transit.Decrypt(rc.ctx, name, it.Ciphertext, cx)
		if err != nil {
			return batchResult{}, err
		}
		out := base64.StdEncoding.EncodeToString(pt)
		vcrypto.Zero(pt)
		return batchResult{Plaintext: out}, nil
	})
}

func (s *Server) transitRewrap(rc *reqCtx) (any, error) {
	name := rc.r.PathValue("name")
	return s.runBatch(rc, func(it batchItem) (batchResult, error) {
		if it.Ciphertext == "" {
			return batchResult{}, badRequest("ciphertext is required")
		}
		cx, err := b64("context", it.Context)
		if err != nil {
			return batchResult{}, err
		}
		ct, v, err := s.core.Transit.Rewrap(rc.ctx, name, it.Ciphertext, cx)
		return batchResult{Ciphertext: ct, KeyVersion: v}, err
	})
}

func (s *Server) transitDataKey(rc *reqCtx) (any, error) {
	var req struct {
		Context     string `json:"context"`
		Bits        int    `json:"bits"`
		WrappedOnly bool   `json:"wrapped_only"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	cx, err := b64("context", req.Context)
	if err != nil {
		return nil, err
	}
	dk, ct, v, err := s.core.Transit.DataKey(rc.ctx, rc.r.PathValue("name"), cx, req.Bits)
	if err != nil {
		return nil, invalid(err)
	}
	defer vcrypto.Zero(dk)
	out := map[string]any{"ciphertext": ct, "key_version": v}
	if !req.WrappedOnly {
		out["plaintext"] = base64.StdEncoding.EncodeToString(dk)
	}
	return out, nil
}

func (s *Server) transitSign(rc *reqCtx) (any, error) {
	var req struct {
		Input string `json:"input"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	in, err := b64("input", req.Input)
	if err != nil {
		return nil, err
	}
	sig, v, err := s.core.Transit.Sign(rc.ctx, rc.r.PathValue("name"), in)
	if err != nil {
		return nil, err
	}
	return map[string]any{"signature": sig, "key_version": v}, nil
}

func (s *Server) transitVerify(rc *reqCtx) (any, error) {
	var req struct {
		Input     string `json:"input"`
		Signature string `json:"signature"`
		HMAC      string `json:"hmac"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	in, err := b64("input", req.Input)
	if err != nil {
		return nil, err
	}
	var ok bool
	switch {
	case req.Signature != "":
		ok, err = s.core.Transit.Verify(rc.ctx, rc.r.PathValue("name"), in, req.Signature)
	case req.HMAC != "":
		ok, err = s.core.Transit.VerifyHMAC(rc.ctx, rc.r.PathValue("name"), in, req.HMAC)
	default:
		return nil, badRequest("signature or hmac is required")
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"valid": ok}, nil
}

func (s *Server) transitHMAC(rc *reqCtx) (any, error) {
	var req struct {
		Input string `json:"input"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	in, err := b64("input", req.Input)
	if err != nil {
		return nil, err
	}
	mac, err := s.core.Transit.HMAC(rc.ctx, rc.r.PathValue("name"), in)
	if err != nil {
		return nil, err
	}
	return map[string]any{"hmac": mac}, nil
}
