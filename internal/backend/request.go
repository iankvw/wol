package backend

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/iankvw/wol/internal/magic"
	"github.com/iankvw/wol/internal/netguard"
)

const maxPOSTBodyBytes = 8 * 1024

type wakeRequest struct {
	Host string
	MAC  magic.MAC
	Port uint16
}

type reqError struct {
	Status  int
	Message string
}

type rawFields struct {
	hostMissing   bool
	hostWrongType bool
	hostStr       string

	macMissing   bool
	macWrongType bool
	macStr       string

	portInvalid bool
	portVal     uint16
}

func extractWakeRequest(w http.ResponseWriter, r *http.Request) (wakeRequest, *reqError) {
	var raw rawFields
	if r.Method == http.MethodPost {
		var rerr *reqError
		raw, rerr = extractPOSTFields(w, r)
		if rerr != nil {
			return wakeRequest{}, rerr
		}
	} else {
		raw = extractGETFields(r)
	}
	return validateFields(raw)
}

func extractPOSTFields(w http.ResponseWriter, r *http.Request) (rawFields, *reqError) {
	if ce := strings.TrimSpace(r.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		return rawFields{}, &reqError{Status: http.StatusUnsupportedMediaType, Message: MsgUnsupportedEncoding}
	}

	isJSON := false
	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		mediaType, params, err := mime.ParseMediaType(ct)
		if err == nil {
			if cs, ok := params["charset"]; ok && strings.TrimSpace(cs) != "" && !strings.EqualFold(strings.TrimSpace(cs), "utf-8") {
				return rawFields{}, &reqError{Status: http.StatusUnsupportedMediaType, Message: MsgUnsupportedCharset}
			}
			isJSON = strings.EqualFold(mediaType, "application/json")
		}
	}

	// Non-application/json payloads are treated as {}, matching Express express.json().
	if !isJSON {
		return rawFields{
			hostMissing: true,
			macMissing:  true,
			portVal:     9,
		}, nil
	}

	limited := http.MaxBytesReader(w, r.Body, maxPOSTBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return rawFields{}, &reqError{Status: http.StatusRequestEntityTooLarge, Message: MsgBodyTooLarge}
		}
		return rawFields{}, &reqError{Status: http.StatusBadRequest, Message: MsgInvalidJSON}
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return rawFields{
			hostMissing: true,
			macMissing:  true,
			portVal:     9,
		}, nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var top any
	if err := dec.Decode(&top); err != nil {
		return rawFields{}, &reqError{Status: http.StatusBadRequest, Message: MsgInvalidJSON}
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return rawFields{}, &reqError{Status: http.StatusBadRequest, Message: MsgInvalidJSON}
	}

	if trimmed[0] != '{' {
		return rawFields{
			hostMissing: true,
			macMissing:  true,
			portVal:     9,
		}, nil
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return rawFields{}, &reqError{Status: http.StatusBadRequest, Message: MsgInvalidJSON}
	}

	out := rawFields{portVal: 9}
	out.hostMissing, out.hostWrongType, out.hostStr = parseJSONStringField(obj, "targetIp")
	out.macMissing, out.macWrongType, out.macStr = parseJSONStringField(obj, "macAddress")

	portRaw, hasPort := obj["port"]
	if hasPort && !bytes.Equal(bytes.TrimSpace(portRaw), []byte("null")) {
		p, ok := parseJSONPort(bytes.TrimSpace(portRaw))
		if !ok {
			out.portInvalid = true
		} else {
			out.portVal = p
		}
	}

	return out, nil
}

func extractGETFields(r *http.Request) rawFields {
	q := r.URL.Query()
	out := rawFields{portVal: 9}

	out.hostMissing, out.hostWrongType, out.hostStr = parseQueryStringField(q, "ip")
	out.macMissing, out.macWrongType, out.macStr = parseQueryStringField(q, "mac")

	if vals, has := q["port"]; has {
		if len(vals) != 1 {
			out.portInvalid = true
		} else {
			p, ok := parsePortString(vals[0])
			if !ok {
				out.portInvalid = true
			} else {
				out.portVal = p
			}
		}
	}

	return out
}

func parseJSONStringField(obj map[string]json.RawMessage, key string) (missing, wrongType bool, val string) {
	raw, ok := obj[key]
	if !ok {
		return true, false, ""
	}
	trimmedRaw := bytes.TrimSpace(raw)
	if bytes.Equal(trimmedRaw, []byte("null")) {
		return true, false, ""
	}
	var s string
	if err := json.Unmarshal(trimmedRaw, &s); err != nil {
		return false, true, ""
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return true, false, ""
	}
	return false, false, s
}

func parseQueryStringField(q map[string][]string, key string) (missing, wrongType bool, val string) {
	vals, ok := q[key]
	if !ok {
		return true, false, ""
	}
	if len(vals) != 1 {
		return false, true, ""
	}
	s := strings.TrimSpace(vals[0])
	if s == "" {
		return true, false, ""
	}
	return false, false, s
}

func parseJSONPort(raw []byte) (uint16, bool) {
	if len(raw) == 0 {
		return 9, true
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return 0, false
		}
		return parsePortString(s)
	}
	if raw[0] != '-' && (raw[0] < '0' || raw[0] > '9') {
		return 0, false
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil {
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
		return 0, false
	}
	if f == 0 {
		return 9, true
	}
	if f < 1 || f > 65535 {
		return 0, false
	}
	return uint16(f), true
}

func parsePortString(s string) (uint16, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 9, true
	}
	if len(s) > 5 {
		return 0, false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return uint16(n), true
}

func validateFields(raw rawFields) (wakeRequest, *reqError) {
	// Strict §7.5.4 validation order:
	// 1. Missing IP or MAC
	if raw.hostMissing || raw.macMissing {
		return wakeRequest{}, &reqError{Status: http.StatusBadRequest, Message: MsgMissingParams}
	}

	// 2. MAC format error
	if raw.macWrongType {
		return wakeRequest{}, &reqError{Status: http.StatusBadRequest, Message: MsgInvalidMAC}
	}
	mac, err := magic.ParseMAC(raw.macStr)
	if err != nil {
		return wakeRequest{}, &reqError{Status: http.StatusBadRequest, Message: MsgInvalidMAC}
	}

	// 3. Port error
	if raw.portInvalid {
		return wakeRequest{}, &reqError{Status: http.StatusBadRequest, Message: MsgInvalidPort}
	}

	// 4 & 5. Host format / IPv6 literal error
	if raw.hostWrongType {
		return wakeRequest{}, &reqError{Status: http.StatusBadRequest, Message: MsgInvalidHost}
	}
	h, err := netguard.ParseHost(raw.hostStr)
	if err != nil {
		if errors.Is(err, netguard.ErrIPv6Unsupported) {
			return wakeRequest{}, &reqError{Status: http.StatusBadRequest, Message: MsgIPv6Unsupported}
		}
		return wakeRequest{}, &reqError{Status: http.StatusBadRequest, Message: MsgInvalidHost}
	}

	host := h.Domain
	if h.IsLiteral {
		host = h.Addr.String()
	}

	return wakeRequest{
		Host: host,
		MAC:  mac,
		Port: raw.portVal,
	}, nil
}
