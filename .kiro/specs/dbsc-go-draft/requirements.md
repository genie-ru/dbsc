# Requirements Document

## Project Description (Input)
DBSC（Device Bound Session Credentials）の Go による草案実装。サーバー（登録・refresh・短命 Cookie の発行と期限のサーバー側判定・challenge の発行と使い捨て管理・セッションとの照合・アルゴリズム固定）と、ブラウザ役の検証用クライアント（ソフトウェア鍵で TPM を代替した鍵生成・Proof JWT 署名・Cookie 欠落時のリクエスト保留と refresh）を作る。DBSC 数理ノートの前提 A1〜A8・サーバー規則 R1〜R4 を満たし、攻撃シナリオ（盗んだ Cookie の期限切れ後の利用、challenge のリプレイ、セッション取り違え、alg 書き換え、none）をテストで確認する。仕様は W3C webappsec-dbsc Editor's Draft に準拠し、ヘッダは Secure-Session-Registration / Secure-Session-Challenge / Secure-Session-Response / Sec-Secure-Session-Id。

## Introduction
本機能は、DBSC のサーバーとブラウザ役のクライアントを Go で実装する草案である。目的は、DBSC 数理ノートの §4 で示した安全性定理（定理 4.8）の前提とサーバー規則が、実際のコードで満たせることを確かめることにある。

- **DBSC Server**：一次認証の後に DBSC セッションを登録し、短命 Cookie を発行し、challenge と署名による refresh を処理し、アクセス要求を判定する HTTP サーバー
- **DBSC Client**：ブラウザの役割を担う Go のクライアント。TPM の代わりにソフトウェア鍵を使い、Cookie が欠けたときにリクエストを保留して refresh を行う
- **攻撃テスト**：数理ノートの「前提が破れたときに起きること」の表にある攻撃が、すべて失敗することを自動テストで確かめる

草案の範囲外とするもの：実際の TPM との連携、本物のブラウザへの組み込み、Federated sessions、DBSC(E)、永続ストレージ、本番運用向けの性能。

用語は数理ノートに合わせる。$T$ は短命 Cookie の寿命、$\Delta_c$ は challenge の有効期間、$\lambda$ は challenge のビット長を表す。

## Requirements

### Requirement 1: 一次認証と DBSC セッションの登録
**Objective:** As a サイト運営者, I want 一次認証に成功したときだけ DBSC セッションを登録できるようにすること, so that 盗んだ Cookie だけで攻撃者の鍵を登録されることがない（前提 A5、規則 R1）

#### Acceptance Criteria
1. When 利用者がログイン用エンドポイントで正しい一次認証情報を送信した, the DBSC Server shall `Secure-Session-Registration` ヘッダに、対応アルゴリズム、登録パス、新しい challenge を含めて応答する
2. When 有効な登録要求を受け取った, the DBSC Server shall 新しいセッション ID を払い出し、セッション ID と公開鍵の対応を保存する
3. When 登録に成功した, the DBSC Server shall セッション指示 JSON（`session_identifier`、`refresh_url`、`scope`、`credentials`）と短命 Cookie を返す
4. If 登録要求が、一次認証に紐付いた未使用の登録 challenge を伴っていない, the DBSC Server shall 登録を拒否する
5. If 登録要求が Cookie だけを伴い、一次認証を伴っていない, the DBSC Server shall 登録を拒否し、既存セッションの公開鍵を変更しない
6. If 登録用 JWT の署名が、同じ JWT の `jwk` に含まれる公開鍵で検証できない, the DBSC Server shall 登録を拒否する

### Requirement 2: Proof JWT の検証とアルゴリズムの固定
**Objective:** As a サイト運営者, I want 署名の検証方式が登録時に固定され、攻撃者が変更できないこと, so that `none` や algorithm confusion による迂回を防げる（前提 A6、前提 J）

#### Acceptance Criteria
1. The DBSC Server shall 登録時に決めた署名アルゴリズムをセッションごとに保存し、以後の検証ではその保存した値だけを使う
2. If Proof JWT のヘッダの `alg` が、セッションに保存したアルゴリズムと一致しない, the DBSC Server shall 検証に失敗したものとして扱う
3. If Proof JWT のヘッダの `alg` が `none` である, the DBSC Server shall 登録と refresh のどちらでも要求を拒否する
4. If Proof JWT のヘッダの `typ` が `dbsc+jwt` でない, the DBSC Server shall 要求を拒否する
5. If Proof JWT のペイロードを一意に解析できない（重複したキーを含む、`jti` が文字列でない、など）, the DBSC Server shall 要求を拒否する
6. The DBSC Server shall 少なくとも ES256 に対応する

### Requirement 3: challenge の発行と管理
**Objective:** As a サイト運営者, I want challenge が予測できず、使い捨てで、発行先のセッションに紐付いていること, so that リプレイやセッション取り違えを防げる（規則 R2、補題 4.7）

#### Acceptance Criteria
1. When challenge を発行する, the DBSC Server shall 暗号論的に安全な乱数から少なくとも 128 ビットの値を生成する
2. When challenge を発行する, the DBSC Server shall その challenge を、発行先のセッション ID、発行時刻、未使用の状態とともに記録する
3. If 要求に含まれる challenge が、発行から $\Delta_c$ を超えて経過している, the DBSC Server shall 要求を拒否する
4. If 要求に含まれる challenge がすでに使用済みである, the DBSC Server shall 要求を拒否する
5. If 要求に含まれる challenge の発行先セッションが、`Sec-Secure-Session-Id` で示されたセッションと一致しない, the DBSC Server shall 要求を拒否する
6. If 要求に含まれる challenge がサーバーの記録に存在しない, the DBSC Server shall 要求を拒否する

### Requirement 4: refresh による短命 Cookie の再発行
**Objective:** As a 利用者, I want 端末の鍵で所有を証明できればセッションを継続できること, so that 短命 Cookie でも途切れずにサービスを使える（規則 R3）

#### Acceptance Criteria
1. When refresh エンドポイントが `Sec-Secure-Session-Id` だけを伴う要求を受け取った, the DBSC Server shall 状態コード 403 と、新しい challenge を含む `Secure-Session-Challenge` ヘッダを返す
2. When refresh エンドポイントが、有効な challenge に対する正しい署名を `Secure-Session-Response` で受け取った, the DBSC Server shall その challenge を使用済みにし、新しい短命 Cookie を発行する
3. The DBSC Server shall challenge への正しい署名を伴わない要求に対して、Cookie を再発行しない
4. If `Sec-Secure-Session-Id` が存在しないセッションまたは終了したセッションを示す, the DBSC Server shall 要求を拒否する
5. When 同じセッションに対して並行して refresh 要求が届いた, the DBSC Server shall 1 つの challenge につき高々 1 回だけ Cookie を発行する

### Requirement 5: 短命 Cookie とアクセス判定
**Objective:** As a サイト運営者, I want Cookie の期限をサーバー自身が判定すること, so that 攻撃者が `Max-Age` を無視しても、盗んだ Cookie は寿命 $T$ を過ぎれば使えない（前提 A4、規則 R4）

#### Acceptance Criteria
1. The DBSC Server shall 短命 Cookie の値を、推測できない値または改ざんを検出できる値として発行する
2. The DBSC Server shall 短命 Cookie の発行時刻をサーバー側で判定できる形で保持する
3. When 保護されたリソースへの要求を受け取った, the DBSC Server shall 発行から $T$ 以内の、本物の短命 Cookie を伴う場合にだけ受理する
4. If 短命 Cookie の発行から $T$ を超えて経過している, the DBSC Server shall `Max-Age` の値に関わらず要求を拒否する
5. If 短命 Cookie が改ざんされている、または発行した記録がない, the DBSC Server shall 要求を拒否する
6. The DBSC Server shall DBSC で紐付けていない長寿命の資格情報によって、保護されたリソースへのアクセスを許可しない（前提 A7）
7. The DBSC Server shall 短命 Cookie に `Secure`、`HttpOnly`、`SameSite` の属性を付ける

### Requirement 6: セッションの終了
**Objective:** As a 利用者, I want ログアウトやサーバー側の判断でセッションを確実に終了できること, so that 不要になったセッションが残らない

#### Acceptance Criteria
1. When 利用者がログアウトした, the DBSC Server shall セッションを終了し、そのセッションの公開鍵と未使用の challenge を無効にする
2. When 終了したセッションに対する refresh 要求を受け取った, the DBSC Server shall セッション指示 JSON として `{"continue": false}` を返すか、要求を拒否する
3. When DBSC Client が `{"continue": false}` を受け取った, the DBSC Client shall そのセッションの状態と鍵を削除し、保留していたリクエストを Cookie なしで解放する

### Requirement 7: クライアントの鍵の生成と保持
**Objective:** As a 検証者, I want クライアントの秘密鍵が署名操作以外から取り出せない形で扱われること, so that TPM を前提とした設計（前提 A1）をソフトウェアで模擬できる

#### Acceptance Criteria
1. When `Secure-Session-Registration` を受け取った, the DBSC Client shall サーバーが示した対応アルゴリズムから 1 つを選び、セッションごとに新しい鍵ペアを生成する
2. The DBSC Client shall 秘密鍵を、署名操作だけを公開する鍵保管部品の中に保持する
3. The DBSC Client shall 異なるセッションで同じ鍵ペアを再利用しない（前提 P1）
4. The DBSC Client shall 登録用 Proof JWT のヘッダに `alg`、`typ: "dbsc+jwt"`、公開鍵の `jwk` を含め、ペイロードの `jti` に challenge を入れる
5. The DBSC Client shall refresh 用 Proof JWT のヘッダに `jwk` を含めない

### Requirement 8: クライアントのリクエスト保留と refresh
**Objective:** As a 利用者, I want Cookie が切れても自動で refresh が行われ、元のリクエストが再開されること, so that アプリ側で特別な処理をしなくてもセッションが続く（定義 2.8）

#### Acceptance Criteria
1. When 送信しようとするリクエストが、期限内のセッションの範囲に入り、refresh を起こしてよい送信元から送られ、紐付けた Cookie が欠けている, the DBSC Client shall そのリクエストを保留し、セッションの refresh を開始する
2. When refresh が成功した, the DBSC Client shall 新しい Cookie を付けて保留していたリクエストを送信する
3. The DBSC Client shall refresh URL へのリクエストそのものは保留しない（定理 2.9）
4. The DBSC Client shall スコープのルールを後ろから調べ、最初に当てはまったルールの種別で範囲内かどうかを決める（補題 2.6）
5. If 送信元が同一サイト（または同一オリジン）でも `allowed_refresh_initiators` にも当てはまらない, the DBSC Client shall refresh を起こさずにリクエストをそのまま送信する
6. If refresh がサーバーの 5xx 応答で失敗した, the DBSC Client shall セッションを終了せずに、保留していたリクエストを Cookie なしで解放する
7. While あるセッションの refresh を実行中である, the DBSC Client shall 同じセッションについて 2 つ目の refresh を開始しない

### Requirement 9: HTTP メッセージの形式
**Objective:** As a 検証者, I want ヘッダと JSON が W3C の Editor's Draft の形式に従うこと, so that 実装を仕様と突き合わせて確認できる

#### Acceptance Criteria
1. The DBSC Server shall 登録・challenge のヘッダを HTTP Structured Fields（RFC 9651）の文法で出力する
2. The DBSC Client shall `Secure-Session-Registration` と `Secure-Session-Challenge` を Structured Fields として解析し、解析できないヘッダは無視する
3. The DBSC Server shall 登録と refresh の成功応答に `Cache-Control: no-store` を付ける
4. The DBSC Server shall セッション指示 JSON に、`session_identifier`、`refresh_url`、`scope`（`origin`、`include_site`、`scope_specification`）、`credentials`（`type`、`name`、`attributes`）を含める

### Requirement 10: 攻撃シナリオの自動テスト
**Objective:** As a 検証者, I want 数理ノートで挙げた攻撃が実装に対して失敗することを自動で確かめること, so that 定理 4.8 の前提が実装で守られていると確認できる

#### Acceptance Criteria
1. When 攻撃者が盗んだ短命 Cookie を、発行から $T$ を超えた時刻に `Max-Age` を無視して送った, the DBSC Server shall 要求を拒否する
2. When 攻撃者が盗んだセッション ID で refresh を試み、challenge に署名できなかった, the DBSC Server shall Cookie を発行しない
3. When 攻撃者が使用済みの challenge と署名を再送した, the DBSC Server shall 要求を拒否する
4. When 攻撃者が自分のセッション用の challenge と自分の鍵による署名を、被害者のセッション ID とともに送った, the DBSC Server shall 要求を拒否する（演習 4）
5. When 攻撃者が `alg` を `none` または別のアルゴリズムに書き換えた Proof JWT を送った, the DBSC Server shall 要求を拒否する
6. When 攻撃者が盗んだ Cookie だけを伴って登録を試みた, the DBSC Server shall 登録を拒否する
7. When 侵害期間中に署名させた challenge を、発行から $\Delta_c$ を超えた時刻に使った, the DBSC Server shall 要求を拒否する
8. The 攻撃テスト shall 正当なクライアントが同じ条件で refresh とアクセスに成功することも確かめる

### Requirement 11: 時刻とパラメータの扱い
**Objective:** As a 検証者, I want 時刻とパラメータを外から差し替えられること, so that 期限切れのシナリオを実時間を待たずに確実にテストできる

#### Acceptance Criteria
1. The DBSC Server shall 現在時刻を、差し替え可能な時計から取得する
2. The DBSC Server shall $T$、$\Delta_c$、challenge のビット長を設定値として受け取る
3. If challenge のビット長に 128 未満が指定された, the DBSC Server shall 起動を拒否する
4. The DBSC Server shall 登録、challenge の発行、refresh の成否、拒否の理由を構造化ログとして記録し、秘密鍵や Cookie の値はログに含めない
