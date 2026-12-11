package spec

import (
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// SubPlaceholders can be used in the texts, headers and app options of a subscription.
var SubPlaceholders = []string{
	"user", "status", "traffic_used", "traffic_limit", "traffic_left", "traffic_period", "reset_days", "reset_date",
	"reset_in", "expire_date", "days_left",
}

// SubOverrides is what a subscription says. The panel has one, and a squad or a user may replace parts of it.
type SubOverrides struct {
	Title      string `json:"title"`
	Announce   string `json:"announce"`
	SupportURL string `json:"support_url"`
	WebPageURL string `json:"web_page_url"`
	// Headers are sent with the subscription as written.
	Headers map[string]string `json:"headers"`
	// Params are app options from SubParamFields.
	Params map[string]string `json:"params"`
}

// Merge returns o with everything top sets laid over it.
func (o SubOverrides) Merge(top SubOverrides) SubOverrides {
	for _, f := range []struct{ dst, src *string }{
		{&o.Title, &top.Title}, {&o.Announce, &top.Announce}, {&o.SupportURL, &top.SupportURL}, {&o.WebPageURL, &top.WebPageURL},
	} {
		if *f.src != "" {
			*f.dst = *f.src
		}
	}
	o.Headers = overlay(o.Headers, top.Headers)
	o.Params = overlay(o.Params, top.Params)
	return o
}

func overlay(base, top map[string]string) map[string]string {
	out := map[string]string{}
	maps.Copy(out, base)
	for k, v := range top {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

// headers the panel or the HTTP server own
var reservedHeaders = []string{
	"cache-control", "connection", "content-encoding", "content-length", "content-type", "set-cookie", "transfer-encoding",
}

// Validate checks the texts, links, headers and app options.
func (o SubOverrides) Validate() error {
	for field, v := range map[string]string{"title": o.Title, "announce": o.Announce} {
		if err := CheckPlaceholders(v, SubPlaceholders); err != nil {
			return Invalid(field, "%s", err)
		}
	}
	if utf8.RuneCountInString(o.Title) > 100 {
		return Invalid("title", "the title can be at most 100 characters")
	}
	if utf8.RuneCountInString(o.Announce) > 1000 {
		return Invalid("announce", "the announcement can be at most 1000 characters")
	}
	for field, v := range map[string]string{"support_url": o.SupportURL, "web_page_url": o.WebPageURL} {
		if strings.ContainsAny(v, "\r\n") {
			return Invalid(field, "a link is a single line")
		}
	}
	for name, v := range o.Headers {
		switch {
		case !headerName.MatchString(name) || len(name) > 64:
			return Invalid("headers", "%q is not a header name", name)
		case slices.Contains(reservedHeaders, strings.ToLower(name)):
			return Invalid("headers", "the panel sets %s itself", name)
		case strings.ContainsAny(v, "\r\n") || len(v) > 4096:
			return Invalid("headers", "%s must be one line of up to 4096 bytes", name)
		}
		if err := CheckPlaceholders(v, SubPlaceholders); err != nil {
			return Invalid("headers", "%s", err)
		}
	}
	fields := SubParamFields()
	for name, v := range o.Params {
		i := slices.IndexFunc(fields, func(f Field) bool { return f.Path == name })
		if i < 0 {
			return Invalid("params", "unknown option %q", name)
		}
		if err := checkParam(fields[i], v); err != nil {
			return Invalid("params."+name, "%s", err)
		}
	}
	return nil
}

// paramLimits are the longest values apps accept.
var paramLimits = map[string]int{"sub-info-text": 200, "sub-info-button-text": 25}

func checkParam(f Field, v string) error {
	switch {
	case v == "":
		return nil
	case strings.ContainsAny(v, "\r\n") && f.Type != "json":
		return Invalid("", "must be a single line")
	case f.Options != nil && !slices.Contains(f.Options, v):
		return Invalid("", "must be one of: %s", strings.Join(f.Options[1:], ", "))
	case f.Type == "number":
		if _, err := strconv.Atoi(v); err != nil {
			return Invalid("", "must be a whole number")
		}
	case f.Type == "url":
		if u, err := url.Parse(v); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return Invalid("", "must be an http(s) address")
		}
	case f.Type == "json":
		if v != "resetcolors" && !json.Valid([]byte(v)) {
			return Invalid("", "must be json or resetcolors")
		}
	}
	if limit := paramLimits[f.Path]; limit > 0 && utf8.RuneCountInString(v) > limit {
		return Invalid("", "can be at most %d characters", limit)
	}
	if f.Type == "string" {
		return CheckPlaceholders(v, SubPlaceholders)
	}
	return nil
}
