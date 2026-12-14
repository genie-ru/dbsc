# dbsc

DBSC（Device Bound Session Credentials）の Go による草案実装です。W3C の Editor's Draft と、[DBSC 数理ノート](docs/dbsc-math-notes.html)の前提 A1〜A8・サーバー規則 R1〜R4 に沿っています。ノートは数式と 3D 図を CDN から読み込むので、ブラウザで開くときはインターネット接続が必要です。仕様と設計は `.kiro/specs/dbsc-go-draft/` にあります。

## 位置づけ

このリポジトリは草案です。理論もコードも完成したものではなく、今後修正していく前提で置いています。

- **理論は課題として残っている**：数理ノートの前提、定義、定理、証明は検証中の課題です。証明は手で書いた概略で、機械的な検証や第三者の確認は受けていません。前提が足りなかったり、定義や定理を今後書き換えたりする可能性があります。わかっている穴はノートの §8 にまとめています。
- **コードは草案**：現在のソースコードは、ノートの前提と規則が実装できるかを確かめるための草案です。理論を直したらコードも合わせて直します。本番での利用は想定していません。
- **仕様も変わる**：参照している W3C の仕様は Editor's Draft です。仕様が変われば、ヘッダや JSON の形式を含めて追随します。

## 構成

| パッケージ | 役割 |
|---|---|
| `protocol/proof` | Proof JWT（ES256）の作成と、アルゴリズムを固定した検証 |
| `protocol/headers` | DBSC ヘッダ（RFC 9651 Structured Fields） |
| `protocol/instructions` | セッション指示 JSON |
| `protocol/scope` | 範囲と保留の述語（数理ノート §2） |
| `server` | ログイン、登録、refresh、短命 Cookie、保護リソース |
| `client` | ブラウザ役のクライアント（ソフトウェア鍵、リクエストの保留と refresh） |
| `attacktest` | 攻撃シナリオと正当系の統合テスト |

## 動かし方

```sh
go test -race ./...

# 別々のターミナルで（Cookie の寿命を 2 秒にして refresh を見る）
go run ./cmd/dbsc-server -cookie-ttl 2s
go run ./cmd/dbsc-client -interval 2500ms
```

## 仕様との意図的な差分

- 対応アルゴリズムは ES256 だけです。`alg: none` は前提 A6 に反するので、登録でも refresh でも受け付けません。
- 登録 challenge は、ログインした利用者に紐付けます（前提 A5）。
- refresh の challenge は署名の検証より前に消費します。1 つの challenge で署名を試せるのは 1 回だけです。
- クライアントは 403 による再試行を 1 回までに制限します（仕様には上限がありません）。
- Cookie の欠落の判定（仕様 8.6 章）では、名前に加えて Domain・Path・Secure・HttpOnly・SameSite を比べます。仕様は「一致」の定義と属性の取得元を定めていないので、属性は jar に保存した値を使い、既定値は RFC 6265bis に従います。クロスサイトの SameSite=Lax は、安全なメソッドのときだけ付くものとして近似しています。
- 対象外：実際の TPM、Federated sessions、DBSC(E)、永続ストレージ。
