package seal

import "net/http"

var relayReplyHeaders = map[string]bool{
	"Access-Control-Allow-Credentials":       true,
	"Access-Control-Allow-Origin":            true,
	"Access-Control-Expose-Headers":          true,
	"Anthropic-Ratelimit-Requests-Limit":     true,
	"Anthropic-Ratelimit-Requests-Remaining": true,
	"Anthropic-Ratelimit-Requests-Reset":     true,
	"Cache-Control":                          true,
	"Request-Id":                             true,
	"Retry-After":                            true,
	"Timing-Allow-Origin":                    true,
	"Vary":                                   true,
	"X-Funding":                              true,
	"X-Included-Lane":                        true,
	"X-Included-Lane-Until":                  true,
	"X-Included-Until":                       true,
	"X-Kept-Reply-State":                     true,
	"X-Model-Successor":                      true,
	"X-Morse-Keys":                           true,
	"X-Morse-Retry":                          true,
	"X-Morse-Version":                        true,
	"X-Output-Limited":                       true,
	"X-Ratelimit-Limit-Concurrency":          true,
	"X-Ratelimit-Limit-Requests":             true,
	"X-Ratelimit-Remaining-Concurrency":      true,
	"X-Ratelimit-Remaining-Requests":         true,
	"X-Ratelimit-Reset-Requests":             true,
	"X-Request-Id":                           true,
	"X-Should-Retry":                         true,
	"X-Turn-Remaining":                       true,
}

func AllowedRelayReplyHeader(name string) bool {
	return relayReplyHeaders[http.CanonicalHeaderKey(name)]
}
