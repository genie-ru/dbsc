# Technical Design: dbsc-go-draft

## Overview
**Purpose**: DBSC のサーバーと、ブラウザ役のクライアントを Go で実装する草案である。数理ノートの定理 4.8 が依存している前提（A1〜A8、前提 J）とサーバー規則（R1〜R4）が、実際のコードで満たせることを確かめる。
**Users**: 実装を検証する開発者が、テストとデモコマンドで使う。
**Impact**: 空のリポジトリに、Go モジュール `github.com/genie-ru/dbsc` を新しく作る。

### Goals
- 登録、challenge、refresh、アクセス判定を、W3C Editor's Draft のヘッダと JSON の形式で実装する
- 数理ノートの「前提が破れたときに起きること」の表にある攻撃が、すべて失敗することを自動テストで示す
- 正当なクライアントが、Cookie の期限切れをまたいでも途切れずにアクセスできることを示す

### Non-Goals
- 実際の TPM との連携（ソフトウェア鍵で代用する）
- ES384、RS256、`alg: none` への対応（`none` は前提 A6 に反するので恒久的に対象外）
- Federated sessions（`provider_*` パラメータ）、`.well-known/device-bound-sessions`、DBSC(E)
- 永続ストレージ、複数のサーバーインスタンス、本番運用の性能
- DBSC に対応していないクライアント向けの代替経路（前提 A7 を保つため、長寿命の Cookie は発行しない）

## Requirements Traceability

| Requirement | Summary | Components | Interfaces | Flows |
|-------------|---------|------------|------------|-------|
| 1.1–1.6 | 一次認証と登録 | AuthService, RegistrationHandler, ChallengeStore, SessionStore | `Authenticate`, `IssueRegistration`, `ConsumeRegistration` | 登録フロー |
| 2.1–2.6 | Proof JWT とアルゴリズムの固定 | proof パッケージ, RefreshHandler, RegistrationHandler | `proof.Verify`, `proof.VerifySelfSigned` | 登録・refresh フロー |
| 3.1–3.6 | challenge の管理 | ChallengeStore | `Issue`, `Consume` | refresh フロー |
| 4.1–4.5 | refresh | RefreshHandler, ChallengeStore, CookieStore | `ServeHTTP` | refresh フロー |
| 5.1–5.7 | 短命 Cookie とアクセス判定 | CookieStore, AccessGuard | `Issue`, `Lookup`, `Middleware` | アクセス判定 |
| 6.1–6.3 | セッション終了 | LogoutHandler, SessionStore, client.SessionManager | `Terminate` | セッションの状態遷移 |
| 7.1–7.5 | クライアントの鍵 | client.KeyStore, client.SoftwareKey | `Generate`, `Sign` | 登録フロー |
| 8.1–8.7 | 保留と refresh | client.Transport, client.SessionManager, protocol/scope | `RoundTrip`, `scope.InScope`, `scope.Defer` | クライアントの保留フロー |
| 9.1–9.4 | メッセージの形式 | protocol/headers, protocol/instructions | `FormatRegistration`, `ParseChallenges`, `Instructions` | 全フロー |
| 10.1–10.8 | 攻撃テスト | attacktest パッケージ | テストのみ | 全フロー |
| 11.1–11.4 | 時刻とパラメータ | server.Config, clock パッケージ | `Clock`, `Config.Validate` | — |

## Architecture

### Architecture Pattern & Boundary Map
採用するのは、共通のプロトコル層の上にサーバーとクライアントを載せる層状の構成である。これは仕様の 7 章（状態）・8 章（手続き）・9 章（形式）の区分に対応する。

```mermaid
graph TB
    subgraph Cmd
        ServerCmd[cmd dbsc-server]
        ClientCmd[cmd dbsc-client]
    end
    subgraph Server
        Handlers[HTTP Handlers]
        AccessGuard[Access Guard]
        AuthService[Auth Service]
        ChallengeStore[Challenge Store]
        SessionStore[Session Store]
        CookieStore[Cookie Store]
    end
    subgraph Client
        Transport[Client Transport]
        SessionManager[Session Manager]
        KeyStore[Key Store]
    end
    subgraph Protocol
        Proof[proof JWS]
        Headers[headers SFV]
        Instructions[instructions JSON]
        Scope[scope predicates]
    end
    Clock[clock]
    ServerCmd --> Handlers
    ClientCmd --> Transport
    Handlers --> AuthService
    Handlers --> ChallengeStore
    Handlers --> SessionStore
    Handlers --> CookieStore
    AccessGuard --> CookieStore
    Handlers --> Proof
    Handlers --> Headers
    Handlers --> Instructions
    Transport --> SessionManager
    SessionManager --> KeyStore
    SessionManager --> Proof
    SessionManager --> Headers
    SessionManager --> Instructions
    Transport --> Scope
    ChallengeStore --> Clock
    CookieStore --> Clock
```

**Architecture Integration**:
- **Selected pattern**: 層状のパッケージ構成。protocol 層は状態を持たない純粋な関数だけからなり、server と client の両方から使われる。
- **Boundaries**: server はサーバー側の状態（鍵、challenge、Cookie）だけを、client はクライアント側の状態（鍵、セッション、Cookie jar）だけを持つ。両者は HTTP を介してしかやり取りしない。攻撃テストもこの境界を守る。
- **Existing patterns preserved**: なし（新規）。
- **Steering compliance**: steering は未作成。数理ノートの定義名（R1〜R4、A1〜A8）をコメントと型名に使い、仕様と実装を追跡できるようにする。

### Technology Stack

| Layer | Choice / Version | Role in Feature | Notes |
|-------|------------------|-----------------|-------|
| Runtime | Go 1.27 | 全体 | `encoding/json/v2`、`crypto/pbkdf2` を使う |
| HTTP | `net/http`（標準） | サーバー、クライアントの Transport | `httptest` でテストする |
| 暗号 | `crypto/ecdsa`、`crypto/rand`、`crypto/sha256`、`crypto/subtle`（標準） | ES256 の署名と検証、乱数 | JWT ライブラリは使わない（research.md 参照） |
| JSON | `encoding/json/v2`（標準） | 指示 JSON と JWT の解析 | 重複キーを拒否する（前提 J） |
| ヘッダ | `github.com/dunglas/httpsfv` v1.1.2 | Structured Fields の生成と解析 | RFC 9651 |
| サイト判定 | `golang.org/x/net/publicsuffix` v0.65.0 | 登録可能ドメインの計算 | クライアントのスコープ判定と Cookie jar |
| ログ | `log/slog`（標準） | 構造化ログ | 秘密情報は出力しない |

## System Flows

### 登録フロー（R1）
```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: POST login with user and password
    S->>S: Authenticate and IssueRegistration bound to userID
    S-->>C: 200 with Secure-Session-Registration ES256 path challenge c0
    C->>C: KeyStore Generate ES256
    C->>S: POST dbsc register with Secure-Session-Response JWT jwk jti c0
    S->>S: VerifySelfSigned then ConsumeRegistration c0
    S->>S: SessionStore Create sid pk ES256
    S-->>C: 200 instructions JSON and Set-Cookie short cookie
```
- 登録 challenge は、ログインした利用者 ID に紐付けて記録する。JWT の `jti` がこの challenge と一致し、未使用かつ $\Delta_c$ 以内のときにだけ登録が成立する（1.4・1.5）。
- 署名の検証は、同じ JWT の `jwk` に入った公開鍵で行う（1.6）。そのときのアルゴリズムは、サーバーが登録ヘッダで提示した集合の中から決める（2.1）。

### refresh フロー（R2・R3）
```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: POST dbsc refresh with Sec-Secure-Session-Id sid
    S->>S: ChallengeStore Issue for sid
    S-->>C: 403 with Secure-Session-Challenge c1 id sid
    C->>C: KeyStore Sign jti c1
    C->>S: POST dbsc refresh with Sec-Secure-Session-Id sid and Secure-Session-Response JWT
    S->>S: Consume c1 for sid then Verify with stored pk and stored alg
    S-->>C: 200 instructions JSON and Set-Cookie new short cookie
```
- `Consume` は「存在する」「未使用」「発行先 sid が要求の sid と一致する」「$\Delta_c$ 以内」を 1 つのロックの中で確かめ、そのまま使用済みにする（3.3–3.6、4.5）。
- 署名の検証には、セッションに保存した公開鍵とアルゴリズムだけを使う。JWT ヘッダの `alg` は、保存値との一致を確かめるためだけに読む（2.1–2.3）。
- challenge に関する失敗（署名の不一致も含む）には、新しい challenge を付けた 403 を返し、Cookie は発行しない（4.3）。存在しない sid には 401 を返す（4.4）。

### クライアントのリクエスト保留
```mermaid
graph TB
    Req[outgoing request] --> Sessions{for each session}
    Sessions --> Alive{t before expiry}
    Alive -- no --> Send[send as is]
    Alive -- yes --> InScope{InScope}
    InScope -- no --> Send
    InScope -- yes --> Allowed{Allowed initiator}
    Allowed -- no --> Send
    Allowed -- yes --> Missing{cookie missing}
    Missing -- no --> Send
    Missing -- yes --> Refresh[refresh once per session]
    Refresh --> Retry[attach new cookie and send]
```
- refresh URL へのリクエストは `InScope` が偽になるので、保留されない（8.3、定理 2.9）。
- refresh は、セッションごとの singleflight で 1 本にまとめる（8.7）。
- 403 を受けた場合の再試行は 1 回まで。407・429 以外の 4xx ではセッションを終了し、5xx ではセッションを残したまま、保留していたリクエストを Cookie なしで送る（8.6、6.3）。

### サーバー側のセッションの状態遷移
```mermaid
stateDiagram-v2
    [*] --> Pending: login succeeded
    Pending --> Active: registration verified
    Pending --> [*]: registration challenge expired
    Active --> Active: refresh verified
    Active --> Terminated: logout
    Terminated --> [*]
```

## Components and Interfaces

| Component | Domain/Layer | Intent | Req Coverage | Key Dependencies | Contracts |
|-----------|--------------|--------|--------------|------------------|-----------|
| proof | Protocol | Proof JWT の生成と、アルゴリズムを固定した検証 | 2.1–2.6, 7.4, 7.5 | crypto/ecdsa (P0), json/v2 (P0) | Service |
| headers | Protocol | DBSC ヘッダの生成と解析 | 9.1, 9.2 | httpsfv (P0) | Service |
| instructions | Protocol | セッション指示 JSON の型と検証 | 1.3, 6.2, 9.4 | json/v2 (P0) | Service |
| scope | Protocol | InScope・Allowed・Defer の述語 | 8.1, 8.3–8.5 | publicsuffix (P0) | Service |
| clock | 共通 | 差し替え可能な時計 | 11.1 | — | Service |
| AuthService | Server | 一次認証 | 1.1, 1.5 | crypto/pbkdf2 (P0) | Service |
| ChallengeStore | Server | challenge の発行と不可分な消費 | 1.4, 3.1–3.6, 4.5 | clock (P0) | Service, State |
| SessionStore | Server | sid と鍵・アルゴリズム・状態の管理 | 1.2, 2.1, 6.1 | — | Service, State |
| CookieStore | Server | 短命 Cookie の発行と照会 | 5.1–5.5 | clock (P0) | Service, State |
| Handlers | Server | login、register、refresh、logout、保護リソース | 1, 4, 5.6, 5.7, 6.1, 6.2, 9.3 | 上記すべて (P0) | API |
| AccessGuard | Server | 保護リソースの受理判定 | 5.3–5.6 | CookieStore (P0) | Service |
| KeyStore | Client | 署名だけを公開する鍵保管 | 7.1–7.3 | crypto/ecdsa (P0) | Service |
| SessionManager | Client | 登録、challenge のキャッシュ、refresh、終了 | 6.3, 7.4, 7.5, 8.2, 8.6, 8.7 | KeyStore (P0), proof (P0) | Service, State |
| Transport | Client | http.RoundTripper として保留と再送を行う | 8.1–8.3, 8.5 | SessionManager (P0), scope (P0) | Service |
| attacktest | Test | 攻撃シナリオと正当系の統合テスト | 10.1–10.8 | server, client (P0) | — |

### Protocol 層

#### proof

| Field | Detail |
|-------|--------|
| Intent | Proof JWT を作り、呼び出し側が指定したアルゴリズムと鍵でだけ検証する |
| Requirements | 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 7.4, 7.5 |

**Responsibilities & Constraints**
- compact JWS（`header.payload.signature`）を扱う。ES256 の署名は 64 バイトの r||s 形式とする（RFC 7518）。
- ヘッダの `alg` が期待値と一致しない場合、`none` の場合、`typ` が `dbsc+jwt` でない場合は、署名を計算する前に拒否する。
- JSON は `encoding/json/v2` で解析し、重複キー、型の不一致、`jti` の欠落を拒否する。

**Contracts**: Service [x]

##### Service Interface
```go
package proof

type Alg string // "ES256" only in this draft

type Signer interface {
    Alg() Alg
    PublicJWK() JWK
    Sign(signingInput []byte) ([]byte, error)
}

type Claims struct {
    JTI           string
    Authorization string // empty when absent
}

// Create builds a compact JWS. includeJWK is true for registration (7.4) and false for refresh (7.5).
func Create(s Signer, c Claims, includeJWK bool) (string, error)

// VerifySelfSigned is used only at registration: it verifies with the jwk in the header
// and requires header.alg to be in allowed (2.1, 1.6).
func VerifySelfSigned(token string, allowed []Alg) (Verified, error)

// Verify is used at refresh: the algorithm and key come from the server's session record (2.1, 2.2).
func Verify(token string, want Alg, pub *ecdsa.PublicKey) (Verified, error)

type Verified struct {
    Claims Claims
    JWK    *JWK // non-nil only from VerifySelfSigned
}

var (
    ErrMalformed   = errors.New("proof: malformed")      // 2.5
    ErrAlgMismatch = errors.New("proof: alg mismatch")   // 2.2
    ErrAlgNone     = errors.New("proof: alg none")       // 2.3
    ErrBadType     = errors.New("proof: typ not dbsc+jwt") // 2.4
    ErrSignature   = errors.New("proof: bad signature")
    ErrUnexpectedJWK = errors.New("proof: jwk present on refresh proof")
)
```
- **Preconditions**: `Verify` の `want` と `pub` は、サーバーのセッション記録から取る。
- **Postconditions**: 返る `Claims.JTI` は空でない文字列である。
- **Invariants**: 検証に使うアルゴリズムは、常に呼び出し側の引数で決まる。

#### headers

| Field | Detail |
|-------|--------|
| Intent | 4 つの DBSC ヘッダを RFC 9651 の形式で生成・解析する |
| Requirements | 9.1, 9.2 |

**Contracts**: Service [x]

##### Service Interface
```go
package headers

const (
    Registration = "Secure-Session-Registration"
    Challenge    = "Secure-Session-Challenge"
    Response     = "Secure-Session-Response"
    SessionID    = "Sec-Secure-Session-Id"
)

type RegistrationEntry struct {
    Algs          []string
    Path          string
    Challenge     string
    Authorization string
}

func FormatRegistration(entries []RegistrationEntry) (string, error)
func ParseRegistration(values []string) []RegistrationEntry // invalid items are skipped (9.2)

type ChallengeEntry struct{ Challenge, SessionID string }

// FormatChallenge emits a single-item list, so it parses both as sf-string and as sf-list.
func FormatChallenge(c ChallengeEntry) (string, error)
func ParseChallenges(values []string) []ChallengeEntry

func FormatString(v string) (string, error)        // Secure-Session-Response, Sec-Secure-Session-Id
func ParseString(value string) (string, error)
```

#### instructions

| Field | Detail |
|-------|--------|
| Intent | セッション指示 JSON の型、既定値の補完、検証 |
| Requirements | 1.3, 6.2, 9.4 |

**Contracts**: Service [x]

##### Service Interface
```go
package instructions

type Instructions struct {
    SessionIdentifier        string       `json:"session_identifier,omitempty"`
    RefreshURL               string       `json:"refresh_url,omitempty"`
    Continue                 *bool        `json:"continue,omitempty"`
    Scope                    *Scope       `json:"scope,omitempty"`
    Credentials              []Credential `json:"credentials,omitempty"`
    AllowedRefreshInitiators []string     `json:"allowed_refresh_initiators,omitempty"`
}

type Scope struct {
    Origin             string `json:"origin,omitempty"`
    IncludeSite        bool   `json:"include_site"`
    ScopeSpecification []Rule `json:"scope_specification,omitempty"`
}

type Rule struct {
    Type   string `json:"type"`   // "include" | "exclude"
    Domain string `json:"domain,omitempty"` // default "*"
    Path   string `json:"path,omitempty"`   // default "/"
}

type Credential struct {
    Type       string `json:"type"` // "cookie"
    Name       string `json:"name"`
    Attributes string `json:"attributes,omitempty"`
}

// Parse decodes strictly (duplicate keys rejected), fills defaults relative to responseURL,
// and validates required keys unless continue is false.
func Parse(body []byte, responseURL *url.URL) (Instructions, error)
func Terminate() Instructions // {"continue": false}
```

#### scope

| Field | Detail |
|-------|--------|
| Intent | 数理ノート §2 の述語をそのまま実装する |
| Requirements | 8.1, 8.3, 8.4, 8.5 |

**Contracts**: Service [x]

##### Service Interface
```go
package scope

type Session struct {
    Domain      string // registrable domain
    ID          string
    RefreshURL  *url.URL
    Scope       instructions.Scope
    Credentials []instructions.Credential
    Expiry      time.Time
    Initiators  []string
}

type Request struct {
    URL       *url.URL
    Initiator *url.URL // origin of the page that started the request
    Cookies   []*http.Cookie
    Deferred  map[string]bool // key Domain+"/"+ID, inherited by refresh requests (前提 B)
}

func HostMatch(pattern, host string) bool                       // 定義 2.4
func Scan(rules []instructions.Rule, u *url.URL) (string, int)   // 補題 2.6: type and 1-based i*, 0 when none
func InScope(s Session, u *url.URL) bool                         // 定義 2.5
func Allowed(s Session, initiator *url.URL) bool                 // 8.3
func Missing(s Session, r Request) bool                          // 8.6: name and Domain, Path, Secure, HttpOnly, SameSite
func Defer(r Request, s Session, now time.Time) bool             // 定義 2.8
```
- `Missing` は仕様 8.6 章に従う。まず、資格情報の属性を持つ Cookie がそのリクエストに付くかを確かめ、付かなければ対象外とする。付くなら、名前と 5 つの属性（Domain、Path、Secure、HttpOnly、SameSite）がすべて一致する Cookie を探す。Cookie ヘッダには属性がないので、属性はクライアントの jar に保存した値を使う。既定値は RFC 6265bis に従い、指示 JSON を返した応答の URL を基準にする。Max-Age と Expires は比べない。Partitioned を持つ資格情報は、セッションの作成時に拒否する（8.9 章）。

#### clock
```go
package clock

type Clock interface{ Now() time.Time }
type Real struct{}
type Fake struct{ /* guarded current time */ }
func (f *Fake) Advance(d time.Duration)
```

### Server 層

#### ChallengeStore

| Field | Detail |
|-------|--------|
| Intent | 予測できない challenge を発行し、条件の確認と消費を不可分に行う |
| Requirements | 1.4, 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 4.5 |

**Contracts**: Service [x] / State [x]

##### Service Interface
```go
type Purpose int
const (
    PurposeRegistration Purpose = iota // bound to a userID
    PurposeRefresh                     // bound to a sid
)

type ChallengeStore interface {
    // Issue returns a base64url string of cfg.ChallengeBits random bits (3.1, 3.2).
    Issue(p Purpose, subject string) (string, error)
    // Consume checks existence, purpose, subject, unused, and age <= DeltaC, then marks used (3.3–3.6, 4.5).
    Consume(c string, p Purpose, subject string) error
    // RevokeSubject invalidates unused challenges for a subject (6.1).
    RevokeSubject(p Purpose, subject string)
}

var (
    ErrUnknownChallenge = errors.New("challenge: unknown")  // 3.6
    ErrExpired          = errors.New("challenge: expired")  // 3.3
    ErrUsed             = errors.New("challenge: used")     // 3.4
    ErrSubjectMismatch  = errors.New("challenge: subject mismatch") // 3.5
)
```
##### State Management
- **State model**: `map[string]record{purpose, subject, issuedAt, used}`
- **Persistence & consistency**: メモリ上のみ。使用済みの記録は $\Delta_c$ を過ぎた後に掃除してよい。
- **Concurrency strategy**: 1 つの `sync.Mutex` の中で、確認と使用済みへの更新を行う。

#### SessionStore

| Field | Detail |
|-------|--------|
| Intent | 登録済みセッションの公開鍵とアルゴリズムを保持する |
| Requirements | 1.2, 2.1, 6.1 |

**Contracts**: Service [x] / State [x]

##### Service Interface
```go
type Session struct {
    ID        string
    UserID    string
    Alg       proof.Alg
    PublicKey *ecdsa.PublicKey
    State     SessionState // Active | Terminated
}

type SessionStore interface {
    Create(userID string, alg proof.Alg, pub *ecdsa.PublicKey) (Session, error) // new random sid
    Get(id string) (Session, bool)
    Terminate(id string) // 6.1
}
```
- **Invariants**: 作成後、`Alg` と `PublicKey` は変更できない（1.5、2.1）。

#### CookieStore

| Field | Detail |
|-------|--------|
| Intent | 推測できない短命 Cookie を発行し、期限をサーバー側で判定する |
| Requirements | 5.1, 5.2, 5.3, 5.4, 5.5 |

**Contracts**: Service [x] / State [x]

##### Service Interface
```go
type CookieStore interface {
    Issue(sid string) (*http.Cookie, error) // 256-bit token; Secure, HttpOnly, SameSite=Lax; Max-Age=T (5.7)
    // Lookup returns the sid only if the token was issued, its session is Active, and now-issuedAt <= T (5.3–5.5).
    Lookup(token string) (sid string, err error)
    RevokeSession(sid string) // 6.1
}
```
- `Max-Age` は参考値として付けるだけで、判定には使わない（5.4）。

#### AuthService
```go
type AuthService interface {
    // Authenticate compares PBKDF2-SHA256 hashes in constant time.
    Authenticate(user, password string) (userID string, err error)
}
```
- 草案では、メモリ上のデモ利用者を設定から読み込む。

#### Handlers

| Field | Detail |
|-------|--------|
| Intent | DBSC のエンドポイントと保護リソースを提供する |
| Requirements | 1.1–1.6, 4.1–4.5, 5.6, 5.7, 6.1, 6.2, 9.3, 11.4 |

**Contracts**: API [x]

##### API Contract

| Method | Endpoint | Request | Response | Errors |
|--------|----------|---------|----------|--------|
| POST | /login | form `user`, `password` | 200 + `Secure-Session-Registration: (ES256);path="/dbsc/register";challenge="c0"` | 401（認証失敗） |
| POST | /dbsc/register | `Secure-Session-Response` に登録用 JWT | 200 + 指示 JSON + `Set-Cookie` + `Cache-Control: no-store` | 400（形式不正）、403（challenge の失敗または署名の不一致） |
| POST | /dbsc/refresh | `Sec-Secure-Session-Id`、任意で `Secure-Session-Response` | 200 + 指示 JSON + `Set-Cookie` + `Cache-Control: no-store`、または 403 + `Secure-Session-Challenge` | 401（存在しない sid）、200 + `{"continue": false}`（終了済み） |
| POST | /logout | 短命 Cookie | 204 | 401 |
| GET | /api/me | 短命 Cookie | 200 JSON | 401 |

- `/dbsc/refresh` の判定順序：sid が存在しなければ 401 → 終了済みなら `continue: false` → proof がなければ 403 + challenge → `Consume` が失敗すれば 403 + 新しい challenge → `Verify` が失敗すれば 403 + 新しい challenge → 成功すれば 200。
- challenge を消費するのは `Verify` の前である。署名が無効だった場合も、その challenge は使用済みになる。これにより、1 つの challenge で何度も署名を試すことはできない。
- ログは `slog` で、`event`（register、challenge_issued、refresh_ok、refresh_rejected、access_denied）、`reason`、`sid` の短縮ハッシュを記録する。Cookie の値と JWT は記録しない（11.4）。

#### AccessGuard
```go
// Middleware admits a request only when CookieStore.Lookup succeeds; no other credential is consulted (5.6).
func (g *AccessGuard) Middleware(next http.Handler) http.Handler
```

#### Config
```go
type Config struct {
    CookieName    string        // default "auth_cookie"
    CookieTTL     time.Duration // T, default 10m
    ChallengeTTL  time.Duration // Δc, default 2m
    ChallengeBits int           // λ, default 256; Validate rejects < 128 (11.3)
    Clock         clock.Clock   // 11.1
    Logger        *slog.Logger
    Users         map[string]string // user -> password, demo only
}
func (c Config) Validate() error
func NewServer(c Config) (*Server, error) // Server implements http.Handler
```

### Client 層

#### KeyStore

| Field | Detail |
|-------|--------|
| Intent | TPM の代わりに、署名操作だけを外に出すソフトウェア鍵を提供する |
| Requirements | 7.1, 7.2, 7.3 |

**Contracts**: Service [x]

##### Service Interface
```go
type KeyStore interface {
    // Generate creates a fresh key pair per call; keys are never reused across sessions (7.3).
    Generate(alg proof.Alg) (KeyHandle, error)
}

// KeyHandle exposes no accessor for private material (7.2, 前提 A1).
type KeyHandle interface {
    proof.Signer
    Destroy()
}
```
- `SoftwareKey` は `*ecdsa.PrivateKey` を非公開フィールドに持つ。パッケージの外から取り出す API は用意しない。

#### SessionManager

| Field | Detail |
|-------|--------|
| Intent | クライアント側の DBSC セッションの状態を管理する |
| Requirements | 6.3, 7.4, 7.5, 8.2, 8.6, 8.7 |

**Contracts**: Service [x] / State [x]

##### Service Interface
```go
type SessionManager interface {
    // HandleResponse processes Registration and Challenge headers on any response.
    HandleResponse(resp *http.Response) error
    // Sessions returns a snapshot for Defer evaluation.
    Sessions() []scope.Session
    // Refresh runs at most one refresh per session concurrently (8.7).
    Refresh(ctx context.Context, domain, id string) (RefreshResult, error)
}

type RefreshResult int
const (
    Refreshed RefreshResult = iota
    Terminated              // 4xx other than 403/407/429, or continue:false (6.3)
    Skipped                 // 5xx or network error; session kept (8.6)
)
```
##### State Management
- **State model**: 登録可能ドメインと sid をキーにした、`{scope.Session, KeyHandle, cachedChallenge}`。
- **Concurrency strategy**: セッションごとの singleflight と、表全体を守る `sync.RWMutex`。

#### Transport
```go
type Transport struct {
    Base     http.RoundTripper
    Jar      http.CookieJar
    Sessions SessionManager
    Clock    clock.Clock
}
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error)

// WithInitiator records the origin that started the request (used by scope.Allowed, 8.5).
func WithInitiator(ctx context.Context, origin *url.URL) context.Context
```
- 送信の前に `scope.Defer` を評価し、真であれば `Refresh` を呼んでから、Cookie を付け直して送信する。応答を受け取った後は、必ず `HandleResponse` を呼ぶ。
- 登録とアクセスの両方で、Cookie の保存と付与は `Jar` に任せる。

## Data Models

### Domain Model
- **サーバー**：`Session`（集約ルート）は、利用者 ID、アルゴリズム、公開鍵、状態を持つ。`Challenge` と `ShortCookie` は、いずれも sid（または利用者 ID）に従属する値で、それ自体のライフサイクルを持つ。
- **不変条件**：
  - 公開鍵とアルゴリズムは作成後に変わらない
  - challenge は一度しか消費できない
  - Cookie は、発行から $T$ を過ぎたら、セッションが Active であっても受理されない

### Data Contracts & Integration
- **登録ヘッダ**：`(ES256);path="/dbsc/register";challenge="<b64url>"`
- **challenge ヘッダ**：`"<b64url>";id="<sid>"`（単一要素の list）
- **登録用 JWT**：ヘッダ `{"alg":"ES256","typ":"dbsc+jwt","jwk":{"kty":"EC","crv":"P-256","x":"…","y":"…"}}`、ペイロード `{"jti":"<c0>"}`
- **refresh 用 JWT**：ヘッダ `{"alg":"ES256","typ":"dbsc+jwt"}`、ペイロード `{"jti":"<c1>"}`
- **指示 JSON**：`session_identifier`、`refresh_url: "/dbsc/refresh"`、`scope: {origin, include_site: false}`、`credentials: [{type: "cookie", name: "auth_cookie", attributes: "Path=/; Secure; HttpOnly; SameSite=Lax"}]`

## Error Handling

### Error Strategy
- protocol 層は番兵エラー（`errors.Is` で判定できるもの）を返す。Handlers がそれを HTTP の状態コードとログの `reason` に変換する。
- サーバーは、拒否の理由を応答の本文に出さない（攻撃者への情報を減らすため）。理由はログにだけ記録する。

### Error Categories and Responses

| 状況 | 状態コード | クライアントの扱い（8.8 章） |
|------|-----------|-----------------------------|
| 形式の不正（ヘッダ、JWT、重複キー） | 400 | 終了 |
| 認証の失敗、存在しない sid、Cookie が無効 | 401 | 終了 |
| challenge の失敗、署名の不一致、`alg` の不一致・`none` | 403 + 新しい challenge | 1 回だけ再試行 |
| 終了済みのセッション | 200 + `{"continue": false}` | 終了 |
| 内部エラー | 500 | セッションは残し、保留を解除 |

### Monitoring
- `slog` の JSON ハンドラで記録する。テストでは、ログに Cookie の値や JWT が含まれないことも確かめる（11.4）。

## Testing Strategy

### Unit Tests
- proof：RFC 7515 A.3 のベクタによる検証、作成と検証の往復、`alg` の不一致・`none`・`typ` の誤り・重複キー・refresh 用 JWT への `jwk` の混入をそれぞれ拒否すること
- headers：仕様 9.1・9.2 の例の解析、生成した値を解析し直すと元に戻ること、不正な項目を読み飛ばすこと
- scope：命題 2.7 の反例、定義 2.4 のワイルドカード、定理 2.9（refresh URL は範囲外）、補題 2.6（後ろから調べること）
- ChallengeStore：$\Delta_c$ の境界（ちょうど $\Delta_c$ なら受理、1ns 超えたら拒否）、二重消費、subject の不一致、並行した `Consume` で成功するのが 1 回だけであること
- CookieStore：$T$ の境界、改ざんした値、終了したセッション

### Integration Tests（attacktest）
- 正当系：ログイン → 登録 → アクセス → `Fake.Advance(T+1)` → 自動 refresh → アクセス成功（10.8）
- 攻撃 10.1〜10.7 をそれぞれ 1 つのテストにする。攻撃者は「被害者のクライアントから Cookie と sid をコピーする」ことと、「侵害期間中だけ被害者の `KeyHandle.Sign` を呼べる」ことでモデル化する（前提 A1）
- 並行性：同じセッションへの refresh を 50 本同時に起こしても、Cookie の発行は高々 1 回で、全リクエストが成功すること（4.5、8.7）
- 5xx の注入：refresh が 500 を返したとき、クライアントのセッションが残ること（8.6）

## Security Considerations
- 乱数はすべて `crypto/rand` から取る。challenge は 256 ビット、Cookie は 256 ビット、sid は 128 ビット以上とする。
- 比較には `crypto/subtle.ConstantTimeCompare` を使う（パスワードのハッシュの比較）。
- 仕様との意図的な差分：`alg: none` を受け付けない。登録 challenge を一次認証に紐付ける。challenge は署名の検証より前に消費する。

## Supporting References
- パッケージ構成の案：
  - `protocol/proof`、`protocol/headers`、`protocol/instructions`、`protocol/scope`、`clock`
  - `server`、`client`、`attacktest`
  - `cmd/dbsc-server`、`cmd/dbsc-client`
