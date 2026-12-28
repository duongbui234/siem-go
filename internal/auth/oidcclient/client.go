// Package oidcclient nói chuyện với một nhà cung cấp OIDC thay cho auth: đọc cấu hình của nó (discovery), dựng địa chỉ
// đăng nhập, đổi mã lấy token và kiểm ID token (LLD 10 mục 3.5). Nó cài auth.Provider; auth không biết HTTP hay chữ
// ký, còn gói này không biết người, vai trò hay PostgreSQL.
//
// Phép kiểm chữ ký, iss và aud dùng github.com/coreos/go-oidc, luồng OAuth 2 dùng golang.org/x/oauth2: đây là mật mã và
// giao thức, chỗ tự viết dễ sai theo cách không bài thử nào thấy. Hạn của token, nonce và azp thì kiểm ở đây, vì
// go-oidc không có dung sai giờ và không kiểm nonce.
//
// Đây là biên tin cậy: mọi byte đọc ở đây do nhà cung cấp gửi. Đích nối do người có quyền sửa tệp cấu hình khai và
// thường là địa chỉ nội bộ, nên không đi qua platform/egress (cùng lý do với ClickHouse); bù lại không theo chuyển
// hướng, không đọc HTTP_PROXY, có hạn và trần cỡ thân.
package oidcclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	// callTimeout là hạn của một lời gọi tới nhà cung cấp, gồm cả đọc thân (LLD 10 mục 5).
	callTimeout = 5 * time.Second
	// maxBody là số byte tối đa đọc từ một câu trả lời: discovery, bộ khoá và token đều chỉ vài KiB.
	maxBody = 1 << 20
	// clockSkew là độ lệch giờ được bỏ qua khi kiểm exp, iat và nbf.
	clockSkew = 30 * time.Second
	// maxShown là số ký tự tối đa của một chữ từ nhà cung cấp được chép vào lỗi, tức vào log.
	maxShown = 200
)

// Config là cách tới một nhà cung cấp. Mọi trường trừ CA bắt buộc.
type Config struct {
	Issuer       string // đúng từng ký tự như nhà cung cấp tự xưng; https, hay http tới loopback
	ClientID     string
	ClientSecret logging.Secret
	RedirectURL  string
	Scopes       []string
	GroupsClaim  string
	CA           []byte // PEM; nil là tin CA của hệ điều hành, khác nil là chỉ tin CA này
}

// Client là một nhà cung cấp. Dùng đồng thời được.
type Client struct {
	cfg  Config
	http *http.Client
	now  func() time.Time

	mu    sync.Mutex
	cache *discovered // nil khi chưa đọc được cấu hình lần nào
}

// discovered là những gì đọc được từ nhà cung cấp một lần rồi giữ: endpoint và bộ khoá (go-oidc tự tải lại khi gặp
// kid lạ).
type discovered struct {
	verifier *oidc.IDTokenVerifier
	endpoint oauth2.Endpoint
}

var _ auth.Provider = (*Client)(nil)

// New kiểm cấu hình và dựng client HTTP. Không chạm mạng: nhà cung cấp chết lúc khởi động thì api vẫn chạy, và tài
// khoản khẩn cấp vẫn vào được. Lỗi khi CA không đọc được hay thiếu trường.
func New(cfg Config) (*Client, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.ClientSecret == "" || cfg.RedirectURL == "" || cfg.GroupsClaim == "" {
		return nil, errors.New("oidcclient: Issuer, ClientID, ClientSecret, RedirectURL and GroupsClaim are required")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CA != nil {
		tlsConfig.RootCAs = x509.NewCertPool()
		if !tlsConfig.RootCAs.AppendCertsFromPEM(cfg.CA) {
			return nil, errors.New("oidcclient: the CA file holds no certificate")
		}
	}
	transport := &http.Transport{
		// Proxy để nil là không đọc HTTP_PROXY, như mọi client khác của siem-go.
		DialContext:         (&net.Dialer{Timeout: callTimeout}).DialContext,
		TLSClientConfig:     tlsConfig,
		TLSHandshakeTimeout: callTimeout,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        4,
		IdleConnTimeout:     time.Minute,
	}
	return &Client{cfg: cfg, now: time.Now, http: &http.Client{
		Timeout:   callTimeout,
		Transport: capped{transport},
		// Không theo chuyển hướng: endpoint đã do discovery nói, còn theo thì client secret đi tới chỗ không ai khai.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// capped đặt trần cỡ thân cho mọi câu trả lời. go-oidc đọc bộ khoá bằng io.ReadAll, nên trần phải nằm dưới nó.
type capped struct{ next http.RoundTripper }

// RoundTrip cài http.RoundTripper.
func (c capped) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := c.next.RoundTrip(req)
	if err == nil {
		resp.Body = http.MaxBytesReader(nil, resp.Body, maxBody)
	}
	return resp, err
}

// discover trả cấu hình của nhà cung cấp, đọc ở lần đầu cần tới. Hỏng thì không nhớ, lần sau đọc lại. Không giữ khoá
// trong lúc gọi mạng: nhà cung cấp chậm thì các yêu cầu không xếp hàng sau nhau; vài yêu cầu đầu có thể cùng đọc.
// Lỗi bọc auth.ErrProviderUnreachable.
func (c *Client) discover(ctx context.Context) (*discovered, error) {
	c.mu.Lock()
	cached := c.cache
	c.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	// go-oidc chỉ giữ client lấy từ ctx, không giữ ctx: bộ khoá sau này tải bằng context.Background, có hạn của client.
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, c.http), c.cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("%w: discovery: %s", auth.ErrProviderUnreachable, shown(err.Error()))
	}
	var more struct {
		JWKS        string   `json:"jwks_uri"`
		AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := provider.Claims(&more); err != nil {
		return nil, fmt.Errorf("%w: discovery: %s", auth.ErrProviderUnreachable, shown(err.Error()))
	}
	endpoint := provider.Endpoint()
	for _, u := range []string{endpoint.AuthURL, endpoint.TokenURL, more.JWKS} {
		if !secureLike(u, c.cfg.Issuer) {
			return nil, fmt.Errorf("%w: discovery names an endpoint that is not https: %s", auth.ErrProviderUnreachable, shown(u))
		}
	}
	// Đặt cách gửi client secret theo discovery thay vì để oauth2 dò: dò là gửi một mã đăng nhập hai lần. Không nói gì
	// thì client_secret_basic là mặc định của chuẩn.
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	if !slices.Contains(more.AuthMethods, "client_secret_basic") && slices.Contains(more.AuthMethods, "client_secret_post") {
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	found := &discovered{
		// SkipExpiryCheck: exp, iat, nbf kiểm ở verify, với dung sai clockSkew và lỗi riêng cho lệch giờ.
		verifier: provider.Verifier(&oidc.Config{ClientID: c.cfg.ClientID, SkipExpiryCheck: true}),
		endpoint: endpoint,
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = found
	}
	return c.cache, nil
}

// secureLike cho biết endpoint có đủ an toàn cho một nhà cung cấp ở issuer không: https luôn được; http chỉ khi chính
// issuer là http, mà cấu hình chỉ cho thế với loopback.
func secureLike(endpoint, issuer string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "http" && strings.HasPrefix(issuer, "http://") && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())
}

// oauth dựng cấu hình oauth2 cho các endpoint đã đọc.
func (c *Client) oauth(d *discovered) *oauth2.Config {
	return &oauth2.Config{
		ClientID: c.cfg.ClientID, ClientSecret: c.cfg.ClientSecret.Reveal(), RedirectURL: c.cfg.RedirectURL,
		Scopes: c.cfg.Scopes, Endpoint: d.endpoint,
	}
}

// AuthURL cài auth.Provider: trang đăng nhập với state, nonce và thử thách PKCE S256 của verifier.
func (c *Client) AuthURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	d, err := c.discover(ctx)
	if err != nil {
		return "", err
	}
	return c.oauth(d).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), nil
}

// Exchange cài auth.Provider: đổi mã kèm verifier, rồi kiểm ID token.
func (c *Client) Exchange(ctx context.Context, code logging.Secret, nonce, verifier string) (auth.ProviderClaims, error) {
	d, err := c.discover(ctx)
	if err != nil {
		return auth.ProviderClaims{}, err
	}
	token, err := c.oauth(d).Exchange(context.WithValue(ctx, oauth2.HTTPClient, c.http), code.Reveal(), oauth2.VerifierOption(verifier))
	if err != nil {
		return auth.ProviderClaims{}, tokenError(err)
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" {
		return auth.ProviderClaims{}, fmt.Errorf("%w: the token response has no id_token", auth.ErrProviderRefused)
	}
	claims, err := c.verify(ctx, d, raw, nonce)
	if err != nil {
		return auth.ProviderClaims{}, err
	}
	claims.RefreshToken = logging.Secret(token.RefreshToken)
	return claims, nil
}

// Refresh cài auth.Provider: đổi refresh token lấy token mới, rồi kiểm ID token nếu câu trả lời có (chuẩn không bắt
// buộc). Claim rỗng Subject là câu trả lời không kèm ID token.
//
// RefreshToken của kết quả có giá trị mỗi khi endpoint token trả lời thành công, KỂ CẢ khi hàm trả lỗi: nhà cung cấp
// xoay vòng token thì token cũ đã chết, bỏ token mới đi là lần hỏi sau bị từ chối và người đó bị đá ra oan.
//
// Lỗi: auth.ErrRefreshRejected khi nhà cung cấp trả HTTP 400 với invalid_grant hay invalid_request; mọi lỗi khác
// (mạng, 5xx, invalid_client, ID token không kiểm được) là "chưa biết", người gọi giữ phiên và hỏi lại sau.
func (c *Client) Refresh(ctx context.Context, token logging.Secret) (auth.ProviderClaims, error) {
	var out auth.ProviderClaims
	d, err := c.discover(ctx)
	if err != nil {
		return out, err
	}
	// Một token chỉ có refresh token là đã "hết hạn", nên Token() đi đúng một lượt refresh_token tới endpoint token.
	source := c.oauth(d).TokenSource(context.WithValue(ctx, oauth2.HTTPClient, c.http), &oauth2.Token{RefreshToken: token.Reveal()})
	fresh, err := source.Token()
	if err != nil {
		if refused, ok := errors.AsType[*oauth2.RetrieveError](err); ok && refused.Response != nil &&
			refused.Response.StatusCode == http.StatusBadRequest &&
			(refused.ErrorCode == "invalid_grant" || refused.ErrorCode == "invalid_request") {
			return out, fmt.Errorf("%w: the token endpoint answered 400 %q", auth.ErrRefreshRejected, refused.ErrorCode)
		}
		return out, tokenError(err)
	}
	if raw, ok := fresh.Extra("id_token").(string); ok && raw != "" {
		// Token của lượt làm mới không mang nonce: nonce gắn token với một lượt đăng nhập, mà đây không phải lượt nào.
		out, err = c.verify(ctx, d, raw, "")
	}
	out.RefreshToken = logging.Secret(fresh.RefreshToken)
	return out, err
}

// tokenError phân loại lỗi của endpoint token: mạng và 5xx là không tới được, còn lại là bị từ chối. Câu lỗi chỉ giữ
// mã HTTP và mã lỗi OAuth: thân câu trả lời do nhà cung cấp đặt và có thể chép lại thứ đã gửi.
func tokenError(err error) error {
	if refused, ok := errors.AsType[*oauth2.RetrieveError](err); ok {
		status, kind := 0, auth.ErrProviderRefused
		if refused.Response != nil {
			status = refused.Response.StatusCode
		}
		if status >= http.StatusInternalServerError {
			kind = auth.ErrProviderUnreachable
		}
		return fmt.Errorf("%w: the token endpoint answered %d %q", kind, status, shown(refused.ErrorCode))
	}
	_, network := errors.AsType[*url.Error](err)
	if network || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return fmt.Errorf("%w: token endpoint: %w", auth.ErrProviderUnreachable, err)
	}
	return fmt.Errorf("%w: token endpoint: %s", auth.ErrProviderRefused, shown(err.Error()))
}

// verify kiểm một ID token: chữ ký theo bộ khoá của nhà cung cấp (không nhận "none" hay HS*), iss, aud, azp, nonce, rồi
// hạn dùng. nonce rỗng là token của lượt làm mới, vốn không có nonce. Khoá ký không tải được thì từ chối.
func (c *Client) verify(ctx context.Context, d *discovered, raw, nonce string) (auth.ProviderClaims, error) {
	var out auth.ProviderClaims
	refused := func(format string, args ...any) (auth.ProviderClaims, error) {
		return auth.ProviderClaims{}, fmt.Errorf("%w: "+format, append([]any{auth.ErrProviderRefused}, args...)...)
	}
	token, err := d.verifier.Verify(ctx, raw)
	if err != nil {
		return refused("%s", shown(err.Error()))
	}
	var more struct {
		AZP string `json:"azp"`
		NBF *int64 `json:"nbf"`
	}
	all := map[string]json.RawMessage{}
	if err := token.Claims(&all); err != nil {
		return refused("claims: %s", shown(err.Error()))
	}
	if err := token.Claims(&more); err != nil {
		return refused("claims: %s", shown(err.Error()))
	}
	switch {
	case token.Subject == "":
		return refused("no sub claim")
	case nonce != "" && token.Nonce != nonce:
		return refused("the nonce does not match this sign-in")
	case (len(token.Audience) > 1 || more.AZP != "") && more.AZP != c.cfg.ClientID:
		return refused("azp names another client")
	case token.Expiry.Unix() <= 0 || token.IssuedAt.Unix() <= 0:
		return refused("no exp or iat claim")
	}
	now := c.now()
	if now.After(token.Expiry.Add(clockSkew)) || token.IssuedAt.After(now.Add(clockSkew)) ||
		more.NBF != nil && time.Unix(*more.NBF, 0).After(now.Add(clockSkew)) {
		return auth.ProviderClaims{}, fmt.Errorf("%w: issued %s, expires %s, this server says %s", auth.ErrTokenTime,
			token.IssuedAt.UTC().Format(time.RFC3339), token.Expiry.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}

	out.Issuer, out.Subject = token.Issuer, token.Subject
	// Claim tuỳ chọn sai kiểu thì coi như không có, trừ claim nhóm: nó quyết vai trò, nên sai kiểu là từ chối.
	_ = json.Unmarshal(all["preferred_username"], &out.Username)
	_ = json.Unmarshal(all["email"], &out.Email)
	_ = json.Unmarshal(all["amr"], &out.AMR)
	if groups, ok := all[c.cfg.GroupsClaim]; ok && string(groups) != "null" {
		var one string
		switch {
		case json.Unmarshal(groups, &out.Groups) == nil:
		case json.Unmarshal(groups, &one) == nil: // một nhóm duy nhất, có nhà cung cấp gửi thành chuỗi
			out.Groups = []string{one}
		default:
			return refused("the %s claim is not a string or a list of strings", c.cfg.GroupsClaim)
		}
		out.HasGroups = true
	}
	return out, nil
}

// shown cắt một chữ từ nhà cung cấp trước khi nó vào câu lỗi, tức vào log: tối đa maxShown byte, một dòng.
func shown(s string) string {
	if len(s) > maxShown {
		s = s[:maxShown] + "…"
	}
	return strings.ToValidUTF8(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s), "")
}
