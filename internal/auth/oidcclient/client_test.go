package oidcclient_test

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	gocmp "github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/auth/oidcclient"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: oidcclient.Client trên một nhà cung cấp giả chạy TLS trong tiến trình. Bản giả ký token thật bằng khoá của nó,
// nên mọi phép kiểm chữ ký chạy như với nhà cung cấp thật; bài trên Dex nằm ở internal/e2e. Dex v2.45.1 không đòi PKCE
// (LLD 10 mục 3.0), nên chỉ bản giả này chứng minh được verifier được gửi đúng.

const (
	clientID     = "siem-go"
	clientSecret = "bi-mat-cua-client" //nolint:gosec // G101: bí mật giả của nhà cung cấp giả
	redirectURL  = "http://127.0.0.1:8086/login/oidc/callback"
)

// provider là nhà cung cấp giả. Mọi trường chỉnh được trước lời gọi; mu giữ chúng vì server chạy ở goroutine khác.
type provider struct {
	srv *httptest.Server
	key *ecdsa.PrivateKey

	mu        sync.Mutex
	claims    map[string]any                  // claim của ID token kế tiếp
	sign      func(*testing.T, []byte) string // nil là ký ES256 bằng key
	challenge string                          // code_challenge của AuthURL gần nhất
	tokenCode int                             // khác 0: /token trả mã này kèm lỗi OAuth
	tokenErr  string
	noIDToken bool   // /token không trả id_token, như lượt làm mới được phép
	rotated   string // refresh token /token trả; rỗng là "lam-moi-1"
	noRefresh bool   // /token không trả refresh token mới
	keysCode  int    // khác 0: /keys trả mã này
	discovery int    // khác 0: discovery trả mã này
	metadata  map[string]any
	forms     []url.Values // thân của các lần gọi /token
	basics    []string     // tên:mật khẩu của Basic auth ở các lần đó
}

// newProvider dựng nhà cung cấp giả, sống tới hết bài, với một người hợp lệ.
func newProvider(t *testing.T) *provider {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &provider{key: key}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.srv.Close)
	now := time.Now()
	p.claims = map[string]any{
		"iss": p.srv.URL, "aud": clientID, "sub": "sub-truc-1", "nonce": "nonce-1",
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		"preferred_username": "truc-1", "email": "truc-1@lab.example", "groups": []string{"soc"}, "amr": []string{"pwd", "otp"},
	}
	p.metadata = map[string]any{
		"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/auth", "token_endpoint": p.srv.URL + "/token",
		"jwks_uri": p.srv.URL + "/keys", "id_token_signing_alg_values_supported": []string{"ES256"},
	}
	return p
}

// serve trả discovery, bộ khoá và token.
func (p *provider) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	reply := func(status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		if p.discovery != 0 {
			reply(p.discovery, map[string]string{"error": "hong"})
			return
		}
		reply(http.StatusOK, p.metadata)
	case "/keys":
		if p.keysCode != 0 {
			reply(p.keysCode, map[string]string{"error": "hong"})
			return
		}
		reply(http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	case "/token":
		_ = r.ParseForm()
		p.forms = append(p.forms, r.PostForm)
		user, password, _ := r.BasicAuth()
		p.basics = append(p.basics, user+":"+password)
		if p.tokenCode != 0 {
			reply(p.tokenCode, map[string]string{"error": p.tokenErr, "error_description": "chi tiet khong duoc vao log"})
			return
		}
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if p.challenge != "" && base64.RawURLEncoding.EncodeToString(sum[:]) != p.challenge {
			reply(http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		payload, _ := json.Marshal(p.claims)
		var idToken string
		if p.sign != nil {
			idToken = p.sign(nil, payload)
		} else {
			idToken = signES256(p.key, "k1", payload)
		}
		body := map[string]any{"access_token": "a", "token_type": "Bearer", "id_token": idToken, "refresh_token": cmp.Or(p.rotated, "lam-moi-1")}
		if p.noIDToken {
			delete(body, "id_token")
		}
		if p.noRefresh {
			delete(body, "refresh_token")
		}
		reply(http.StatusOK, body)
	default:
		http.NotFound(w, r)
	}
}

// signES256 ký payload thành một JWT compact với kid. Lỗi ở đây là lỗi của bài, nên trả chuỗi rỗng và bài sẽ thấy.
func signES256(key *ecdsa.PrivateKey, kid string, payload []byte) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, nil)
	if err != nil {
		return ""
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return ""
	}
	out, _ := signed.CompactSerialize()
	return out
}

// client dựng oidcclient tin đúng CA của nhà cung cấp giả.
func (p *provider) client(t *testing.T) *oidcclient.Client {
	t.Helper()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.srv.Certificate().Raw})
	c, err := oidcclient.New(oidcclient.Config{
		Issuer: p.srv.URL, ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURL,
		Scopes: []string{"openid", "offline_access"}, GroupsClaim: "groups", CA: ca,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// set chỉnh nhà cung cấp dưới khoá.
func (p *provider) set(change func(*provider)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change(p)
}

// TestOIDC_CodeFlowWithPKCE: địa chỉ đăng nhập mang state, nonce và thử thách S256; đổi mã gửi đúng verifier, client
// secret bằng Basic, và claim được đọc ra đủ.
func TestOIDC_CodeFlowWithPKCE(t *testing.T) {
	t.Parallel()
	p := newProvider(t)
	c := p.client(t)
	const verifier = "verifier-dai-it-nhat-bon-muoi-ba-ky-tu-0123456789"

	got, err := c.AuthURL(t.Context(), "state-1", "nonce-1", verifier)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	sum := sha256.Sum256([]byte(verifier))
	want := url.Values{
		"state": {"state-1"}, "nonce": {"nonce-1"}, "client_id": {clientID}, "redirect_uri": {redirectURL},
		"response_type": {"code"}, "scope": {"openid offline_access"}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
	}
	if diff := gocmp.Diff(want, q); diff != "" || !strings.HasPrefix(got, p.srv.URL+"/auth?") {
		t.Errorf("AuthURL = %s (-muốn +nhận):\n%s", got, diff)
	}
	p.set(func(p *provider) { p.challenge = q.Get("code_challenge") })

	claims, err := c.Exchange(t.Context(), "ma-1", "nonce-1", verifier)
	if err != nil {
		t.Fatal(err)
	}
	wantClaims := auth.ProviderClaims{
		Issuer: p.srv.URL, Subject: "sub-truc-1", Username: "truc-1", Email: "truc-1@lab.example",
		Groups: []string{"soc"}, HasGroups: true, AMR: []string{"pwd", "otp"}, RefreshToken: "lam-moi-1",
	}
	if diff := gocmp.Diff(wantClaims, claims); diff != "" {
		t.Errorf("claim (-muốn +nhận):\n%s", diff)
	}
	if len(p.basics) != 1 || p.basics[0] != clientID+":"+clientSecret || p.forms[0].Get("client_secret") != "" {
		t.Errorf("client secret phải đi một lần, bằng Basic: %q %v", p.basics, p.forms)
	}
	if _, err := c.Exchange(t.Context(), "ma-1", "nonce-1", "verifier-khac-van-dai-hon-bon-muoi-ba-ky-tu-000"); !errors.Is(err, auth.ErrProviderRefused) {
		t.Errorf("verifier sai: %v, muốn ErrProviderRefused", err)
	}
}

// TestOIDC_RejectsBadToken: mỗi kiểu ID token sai bị từ chối, và lệch giờ được phân biệt với token giả.
func TestOIDC_RejectsBadToken(t *testing.T) {
	t.Parallel()
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := func(_ *testing.T, payload []byte) string {
		enc := base64.RawURLEncoding.EncodeToString
		return enc([]byte(`{"alg":"none","kid":"k1"}`)) + "." + enc(payload) + "."
	}
	hs256 := func(_ *testing.T, payload []byte) string {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte(strings.Repeat(clientSecret, 3))}, nil)
		if err != nil {
			return ""
		}
		signed, err := signer.Sign(payload)
		if err != nil {
			return ""
		}
		out, _ := signed.CompactSerialize()
		return out
	}
	now := time.Now()
	claim := func(name string, value any) func(*provider) {
		return func(p *provider) {
			if value == nil {
				delete(p.claims, name)
				return
			}
			p.claims[name] = value
		}
	}
	for name, tt := range map[string]struct {
		change func(*provider)
		want   error
	}{
		"aud của client khác":         {claim("aud", "may-khac"), auth.ErrProviderRefused},
		"iss khác":                    {claim("iss", "https://ke-gia.example"), auth.ErrProviderRefused},
		"nonce của lượt khác":         {claim("nonce", "nonce-2"), auth.ErrProviderRefused},
		"không có nonce":              {claim("nonce", nil), auth.ErrProviderRefused},
		"không có sub":                {claim("sub", nil), auth.ErrProviderRefused},
		"không có exp":                {claim("exp", nil), auth.ErrProviderRefused},
		"azp của client khác":         {claim("azp", "may-khac"), auth.ErrProviderRefused},
		"nhiều aud mà không có azp":   {claim("aud", []string{clientID, "may-khac"}), auth.ErrProviderRefused},
		"claim nhóm sai kiểu":         {claim("groups", 7), auth.ErrProviderRefused},
		"đã hết hạn":                  {claim("exp", now.Add(-time.Minute).Unix()), auth.ErrTokenTime},
		"cấp ở tương lai":             {claim("iat", now.Add(2*time.Minute).Unix()), auth.ErrTokenTime},
		"chưa tới nbf":                {claim("nbf", now.Add(2*time.Minute).Unix()), auth.ErrTokenTime},
		"alg none":                    {func(p *provider) { p.sign = unsigned }, auth.ErrProviderRefused},
		"ký HS256 bằng client secret": {func(p *provider) { p.sign = hs256 }, auth.ErrProviderRefused},
		"khoá khác, cùng kid": {func(p *provider) {
			p.sign = func(_ *testing.T, b []byte) string { return signES256(other, "k1", b) }
		}, auth.ErrProviderRefused},
		"không tải được khoá ký": {func(p *provider) { p.keysCode = http.StatusInternalServerError }, auth.ErrProviderRefused},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProvider(t)
			p.set(tt.change)
			claims, err := p.client(t).Exchange(t.Context(), "ma", "nonce-1", "v")
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, muốn %v", err, tt.want)
			}
			if diff := gocmp.Diff(auth.ProviderClaims{}, claims); diff != "" {
				t.Errorf("token bị từ chối mà vẫn trả claim:\n%s", diff)
			}
		})
	}
}

// TestOIDC_AcceptsSmallSkewAndOddShapes: lệch giờ trong dung sai 30 giây được nhận; thiếu claim tuỳ chọn hay claim
// nhóm là chuỗi đơn vẫn đọc được, và "không có claim nhóm" khác "có mà rỗng".
func TestOIDC_AcceptsSmallSkewAndOddShapes(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		change    map[string]any
		groups    []string
		hasGroups bool
	}{
		"iat sớm 20 giây":   {map[string]any{"iat": time.Now().Add(20 * time.Second).Unix()}, []string{"soc"}, true},
		"exp trễ 20 giây":   {map[string]any{"exp": time.Now().Add(-20 * time.Second).Unix()}, []string{"soc"}, true},
		"nhóm là một chuỗi": {map[string]any{"groups": "soc"}, []string{"soc"}, true},
		"nhóm rỗng":         {map[string]any{"groups": []string{}}, []string{}, true},
		"không có nhóm":     {map[string]any{"groups": nil}, nil, false},
		"email sai kiểu":    {map[string]any{"email": 7}, []string{"soc"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProvider(t)
			p.set(func(p *provider) {
				maps.Copy(p.claims, tt.change)
			})
			claims, err := p.client(t).Exchange(t.Context(), "ma", "nonce-1", "v")
			if err != nil {
				t.Fatal(err)
			}
			if diff := gocmp.Diff(tt.groups, claims.Groups); diff != "" || claims.HasGroups != tt.hasGroups {
				t.Errorf("Groups = %q, HasGroups = %v; muốn %q, %v", claims.Groups, claims.HasGroups, tt.groups, tt.hasGroups)
			}
		})
	}
}

// TestOIDC_ProviderFailures: mạng và 5xx là không tới được, 4xx là bị từ chối; câu lỗi không chép mô tả của nhà cung
// cấp; discovery hỏng không bị nhớ lại.
func TestOIDC_ProviderFailures(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		status int
		code   string
		want   error
	}{
		"mã đã dùng":        {http.StatusBadRequest, "invalid_grant", auth.ErrProviderRefused},
		"sai client secret": {http.StatusUnauthorized, "invalid_client", auth.ErrProviderRefused},
		"máy chủ lỗi":       {http.StatusInternalServerError, "server_error", auth.ErrProviderUnreachable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProvider(t)
			p.set(func(p *provider) { p.tokenCode, p.tokenErr = tt.status, tt.code })
			_, err := p.client(t).Exchange(t.Context(), "ma-bi-mat", "nonce-1", "v")
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, muốn %v", err, tt.want)
			}
			for _, secret := range []string{"chi tiet khong duoc vao log", "ma-bi-mat", clientSecret} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("lỗi mang %q: %v", secret, err)
				}
			}
			if len(p.forms) != 1 {
				t.Errorf("mã đăng nhập được gửi %d lần, muốn 1", len(p.forms))
			}
		})
	}

	t.Run("discovery hỏng rồi sống lại", func(t *testing.T) {
		t.Parallel()
		p := newProvider(t)
		p.set(func(p *provider) { p.discovery = http.StatusBadGateway })
		c := p.client(t)
		if _, err := c.AuthURL(t.Context(), "s", "n", "v"); !errors.Is(err, auth.ErrProviderUnreachable) {
			t.Fatalf("err = %v, muốn ErrProviderUnreachable", err)
		}
		p.set(func(p *provider) { p.discovery = 0 })
		if _, err := c.AuthURL(t.Context(), "s", "n", "v"); err != nil {
			t.Fatalf("sau khi nhà cung cấp sống lại: %v", err)
		}
	})
	t.Run("endpoint không https", func(t *testing.T) {
		t.Parallel()
		p := newProvider(t)
		p.set(func(p *provider) { p.metadata["token_endpoint"] = "http://10.0.0.1/token" })
		if _, err := p.client(t).AuthURL(t.Context(), "s", "n", "v"); !errors.Is(err, auth.ErrProviderUnreachable) {
			t.Errorf("err = %v, muốn từ chối cấu hình của nhà cung cấp", err)
		}
	})
	t.Run("chứng chỉ không do CA đã khai", func(t *testing.T) {
		t.Parallel()
		p := newProvider(t)
		c, err := oidcclient.New(oidcclient.Config{
			Issuer: p.srv.URL, ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURL, GroupsClaim: "groups",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.AuthURL(t.Context(), "s", "n", "v"); !errors.Is(err, auth.ErrProviderUnreachable) {
			t.Errorf("err = %v, muốn ErrProviderUnreachable", err)
		}
	})
}

// TestOIDC_Refresh: lượt làm mới gửi đúng token bằng grant refresh_token, đọc claim mới không cần nonce, và chia lỗi
// làm hai: chỉ 400 invalid_grant hay invalid_request là "bị từ chối", còn lại là chưa biết. Token đã xoay được trả cả
// khi ID token không kiểm được.
func TestOIDC_Refresh(t *testing.T) {
	t.Parallel()
	claims := func(issuer string) auth.ProviderClaims {
		return auth.ProviderClaims{
			Issuer: issuer, Subject: "sub-truc-1", Username: "truc-1", Email: "truc-1@lab.example",
			Groups: []string{"soc"}, HasGroups: true, AMR: []string{"pwd", "otp"}, RefreshToken: "moi",
		}
	}
	tokenError := func(status int, code string) func(*provider) {
		return func(p *provider) { p.tokenCode, p.tokenErr = status, code }
	}
	for name, tt := range map[string]struct {
		change func(*provider)
		want   error
		token  logging.Secret // RefreshToken của kết quả khi không đủ claim
		full   bool           // đủ claim
	}{
		"xoay token, có ID token":     {change: func(*provider) {}, full: true},
		"không có ID token":           {change: func(p *provider) { p.noIDToken = true }, token: "moi"},
		"không xoay token":            {change: func(p *provider) { p.noRefresh, p.noIDToken = true, true }, token: "cu"},
		"ID token sai, token vẫn mới": {change: func(p *provider) { p.claims["aud"] = "may-khac" }, want: auth.ErrProviderRefused, token: "moi"},
		"người bị khoá":               {change: tokenError(http.StatusBadRequest, "invalid_grant"), want: auth.ErrRefreshRejected},
		"Dex không còn người đó":      {change: tokenError(http.StatusBadRequest, "invalid_request"), want: auth.ErrRefreshRejected},
		"sai client secret":           {change: tokenError(http.StatusUnauthorized, "invalid_client"), want: auth.ErrProviderRefused},
		"lỗi lạ 400":                  {change: tokenError(http.StatusBadRequest, "temporarily_unavailable"), want: auth.ErrProviderRefused},
		"invalid_grant kèm 500":       {change: tokenError(http.StatusInternalServerError, "invalid_grant"), want: auth.ErrProviderUnreachable},
		"discovery hỏng":              {change: func(p *provider) { p.discovery = http.StatusBadGateway }, want: auth.ErrProviderUnreachable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProvider(t)
			p.set(func(p *provider) { p.rotated = "moi"; delete(p.claims, "nonce"); tt.change(p) })

			got, err := p.client(t).Refresh(t.Context(), "cu")
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, muốn %v", err, tt.want)
			}
			if tt.want != nil && !errors.Is(tt.want, auth.ErrRefreshRejected) && errors.Is(err, auth.ErrRefreshRejected) {
				t.Error("chưa biết mà thành bị từ chối")
			}
			want := auth.ProviderClaims{RefreshToken: tt.token}
			if tt.full {
				want = claims(p.srv.URL)
			}
			if diff := gocmp.Diff(want, got); diff != "" {
				t.Errorf("kết quả (-muốn +nhận):\n%s", diff)
			}
			p.set(func(p *provider) {
				for _, form := range p.forms {
					if form.Get("grant_type") != "refresh_token" || form.Get("refresh_token") != "cu" {
						t.Errorf("thân gửi đi = %v", form)
					}
				}
				if p.discovery == 0 && len(p.forms) != 1 {
					t.Errorf("gọi /token %d lần, muốn 1: gửi lại một token đã xoay là tự làm mình bị từ chối", len(p.forms))
				}
			})
		})
	}
}

// TestNew_RefusesBadConfig: thiếu trường hay tệp CA không có chứng chỉ là lỗi ngay lúc khởi động.
func TestNew_RefusesBadConfig(t *testing.T) {
	t.Parallel()
	good := oidcclient.Config{
		Issuer: "https://id.example.org", ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURL, GroupsClaim: "groups",
	}
	noSecret, badCA := good, good
	noSecret.ClientSecret = ""
	badCA.CA = []byte("khong phai PEM")
	for name, cfg := range map[string]oidcclient.Config{"thiếu secret": noSecret, "CA hỏng": badCA} {
		if _, err := oidcclient.New(cfg); err == nil {
			t.Errorf("%s: New nhận", name)
		}
	}
}
