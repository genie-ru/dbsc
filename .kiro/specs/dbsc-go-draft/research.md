# Research & Design Decisions

## Summary
- **Feature**: `dbsc-go-draft`
- **Discovery Scope**: New Feature（グリーンフィールド。リポジトリには README だけがある）
- **Key Findings**:
  - 仕様 9 章を原文で確認した。登録要求はボディなしの POST で、`Secure-Session-Response` に sf-string で包んだ Proof JWT を載せる。refresh 用 JWT には `jwk` を入れない。
  - 仕様は `alg: none` を許すが、数理ノートの前提 A6 に反するので、草案では意図的に受け付けない。仕様との差分として明記する。
  - Go 1.27 の標準 `encoding/json/v2` は重複キーを既定で拒否する。前提 J（一意な解析）を、自前の検査なしで満たせる。

## Research Log

### 仕様 9 章：ヘッダと JSON の形式
- **Context**: 前回の調査では 8.6 章以降を要約でしか確認できていなかった。
- **Sources Consulted**: https://w3c.github.io/webappsec-dbsc/ （8.6〜11 章を分割取得して原文で確認）
- **Findings**:
  - `Secure-Session-Registration` は sf-list。各要素は「アルゴリズムの sf-token を並べた inner-list」で、パラメータに `path`、`challenge`、`authorization`、`provider_*` を持つ。対応アルゴリズムは ES256、ES384、RS256、none。
  - `Secure-Session-Challenge` は ABNF 上は sf-string（パラメータ `id`）だが、8.7 章と例は list として扱っている。仕様内で食い違っている。
  - `Secure-Session-Response` と `Sec-Secure-Session-Id` はどちらも sf-string。
  - JSON の必須キー：`session_identifier`、`scope`（`include_site` が必須）、`credentials`（`type: "cookie"` と空でない `name` が必須）。ただし `continue: false` のときはどれも省略できる。省略可能なキーの既定値は、`refresh_url` がその応答を返した要求の URL、`origin` が提供元のオリジン、ルールの `domain` が `*`、`path` が `/`、`attributes` が空文字列。
  - Proof JWT のヘッダは `typ: "dbsc+jwt"`、`alg`、そして登録時だけ `jwk`。ペイロードは `jti`（challenge）と、登録ヘッダにあった場合だけ `authorization`。`aud` と `iat` は規範の本文に定義がない。
  - クライアントの応答処理（8.8 章）：403 は、キャッシュした challenge を使って再試行する。407・429 以外の 4xx はセッション終了。5xx とネットワークエラーは終了しない。
  - `include_site: true` は、origin のホストが登録可能ドメインそのものの場合だけ許される。refresh URL は HTTPS か localhost でなければならない。
- **Implications**: サーバーは challenge を単一要素の list として出力する。こうすると sf-string と list のどちらとして解析しても受理される。クライアントは list として解析する。サーバー側の拒否コードは、クライアントの 8.8 章の挙動（403 なら再試行、その他の 4xx なら終了）に合わせて選ぶ。

### 依存ライブラリ
- **Context**: Structured Fields、Public Suffix、JSON、パスワード検証の実装方法を決める必要がある。
- **Sources Consulted**: `go list -m -versions`（2026-12-15 実行）、`go doc`
- **Findings**:
  - `github.com/dunglas/httpsfv` は最新が v1.1.2 で、RFC 9651 の Structured Fields を実装している。
  - `golang.org/x/net/publicsuffix` は最新が v0.65.0。
  - Go 1.27 の標準ライブラリで次が使える：`encoding/json/v2`（重複キーを拒否することを実際に動かして確認済み）、`crypto/pbkdf2`、`crypto/ecdsa`、`log/slog`、`net/http/cookiejar`。
- **Implications**: 外部依存は httpsfv と x/net の 2 つだけにする。JWT ライブラリは使わない（下記の判断を参照）。

### ES256 の署名形式
- **Context**: JWS の ES256 署名は ASN.1 DER ではない。
- **Sources Consulted**: RFC 7518 §3.4
- **Findings**: 署名は r と s をそれぞれ 32 バイトのビッグエンディアンで連結した 64 バイト。`crypto/ecdsa` の `SignASN1` が返す DER 形式とは違う。
- **Implications**: proof パッケージで r||s の固定長形式に変換する。テストには、RFC 7515 付録 A.3 の検証ベクタを使う。

## Architecture Pattern Evaluation

| Option | Description | Strengths | Risks / Limitations | Notes |
|--------|-------------|-----------|---------------------|-------|
| 層状パッケージ（protocol / server / client） | 共通の形式処理（JWT、ヘッダ、JSON、スコープ）を下層に置き、サーバーとクライアントがそれを使う | 仕様の 3 層構造（7・8・9 章）と対応する。サーバーとクライアントを並行して実装できる | 共通層の API が変わると両側に影響する | 採用 |
| サーバーとクライアントを別モジュールにする | 2 つの go.mod に分ける | 独立性が高い | 草案としては過剰。共通コードが重複する | 不採用 |
| 既存の JWT ライブラリに乗せる | golang-jwt などを使う | 実装量が減る | ライブラリ側でアルゴリズムが選ばれる API は前提 A6 の要件と相性が悪い。依存が増える | 不採用 |

## Design Decisions

### Decision: Proof JWT を標準ライブラリだけで実装する
- **Context**: 要件 2.1〜2.5 は、アルゴリズムをセッションに固定し、`none` を拒否し、重複キーを拒否することを求めている。
- **Alternatives Considered**:
  1. golang-jwt/jwt — `alg` ヘッダから鍵の種類を選ぶ設計で、誤用すると algorithm confusion を招く
  2. go-jose — 機能が多く、草案には過剰
  3. 標準ライブラリで compact JWS を自前で書く
- **Selected Approach**: 3。検証関数は「期待するアルゴリズム」を引数で受け取り、ヘッダの `alg` は一致を確かめるためだけに使う。
- **Rationale**: アルゴリズムを選ぶ権限が常にサーバー側にあることを、関数のシグネチャで保証できる。
- **Trade-offs**: 暗号まわりのコードを自分で持つことになる。テストベクタで補う。
- **Follow-up**: RFC 7515 A.3 のベクタで検証テストを書く。

### Decision: 短命 Cookie はサーバー側の表で管理する乱数トークンにする
- **Context**: 前提 A4、要件 5.1・5.2・5.5。
- **Alternatives Considered**:
  1. HMAC 付きの自己完結トークン（発行時刻を含む）
  2. 256 ビットの乱数トークンと、サーバー側の表 `token → (sid, issuedAt)`
- **Selected Approach**: 2。
- **Rationale**: 定義 4.2 の $\mathrm{Adv}^{\mathrm{forge}}_{\mathrm{cookie}}$ が 0 になり、偽造の場合（場合 F）を考えなくてよい。セッションを終了したときに即座に無効化することもできる。
- **Trade-offs**: 状態を持つことになる。草案ではメモリ上の表で十分。

### Decision: 登録 challenge を一次認証に紐付ける
- **Context**: 要件 1.4・1.5（前提 A5）。仕様の登録要求にはボディがなく、誰の登録かは challenge とヘッダからしか判断できない。
- **Alternatives Considered**:
  1. ログインで長寿命の Cookie を発行し、登録時にそれを確かめる
  2. ログイン成功時に発行する登録 challenge を、利用者 ID に紐付けて記録する
- **Selected Approach**: 2。登録 challenge は「利用者 ID、発行時刻、未使用」とともに記録し、使用時に消費する。
- **Rationale**: 長寿命の資格情報が存在しないので、前提 A7 と矛盾しない。盗んだ短命 Cookie では登録 challenge を得られない。
- **Trade-offs**: ログインと登録の間に時間制限（$\Delta_c$）がかかる。

### Decision: `alg: none`、ES384、RS256 を受け付けない
- **Context**: 仕様は 4 つのアルゴリズムを挙げている。
- **Selected Approach**: 草案では ES256 だけに対応する。`none` は前提 A6 に反するので、恒久的に受け付けない。
- **Trade-offs**: 仕様との差分になる。README と design.md に明記する。

### Decision: サーバーの拒否コードをクライアントの挙動に合わせる
- **Context**: クライアントは 403 なら再試行し、その他の 4xx ならセッションを終了する（8.8 章）。
- **Selected Approach**: challenge の問題（古い、使用済み、セッション不一致、署名が無効）には、新しい challenge を付けた 403 を返す。存在しないセッションには 401 を返し、終了したセッションには `{"continue": false}` を付けた 200 を返す。
- **Rationale**: 正当なクライアントは 1 回の再試行で回復でき、攻撃者は何度試しても Cookie を得られない。
- **Follow-up**: クライアントの 403 の再試行は 1 回までに制限する。仕様には回数の上限がない。

## Risks & Mitigations
- ES256 の署名形式（DER と r||s）を取り違える — RFC のテストベクタと、往復テストで防ぐ
- 並行した refresh で challenge が二重に消費される — challenge の検査と消費を、1 つのロックの中で不可分に行う
- 仕様の Editor's Draft が変わる — ヘッダ名と JSON のキー名は protocol パッケージの定数に集め、変更箇所を 1 か所にする
- httptest のサーバーは 127.0.0.1 で動き、HTTPS ではない — クライアントの refresh URL の検証で、localhost と 127.0.0.1 を許す（仕様の localhost 例外に合わせる）

## References
- [Device Bound Session Credentials（W3C Editor's Draft）](https://w3c.github.io/webappsec-dbsc/) — 8.8〜8.11 章、9 章
- [RFC 9651 Structured Field Values for HTTP](https://www.rfc-editor.org/rfc/rfc9651) — ヘッダの文法
- [RFC 7515 JWS](https://www.rfc-editor.org/rfc/rfc7515) / [RFC 7518 JWA](https://www.rfc-editor.org/rfc/rfc7518) / [RFC 7517 JWK](https://www.rfc-editor.org/rfc/rfc7517) — Proof JWT
- [github.com/dunglas/httpsfv](https://github.com/dunglas/httpsfv) — Structured Fields の実装
- [DBSC 数理ノート](../../../docs/dbsc-math-notes.html) — 前提 A1〜A8、規則 R1〜R4、定理 4.8
