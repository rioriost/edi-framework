# 4. プロトコル拡張・Supply Chain Graph / AI 統制・本番リリース判定ガイド

**[English](en/04-protocols-ai-and-release-governance.md)** | **日本語**

本書は、P4（AS2 / UN/EDIFACT / ANSI X12 プロトコル・マルチセル移行・容量評価）、P5（Supply Chain Graph と HorizonDB AI ガバナンス境界）、および P6（R01–R18 受入判定・3 者承認・段階カナリアリリース統制）の管理・運用方法と、実本番環境へ適用する際の最終チェックリストを説明します。

---

## 4.1 国際プロトコル（AS2 / UN/EDIFACT / ANSI X12）・4 軸 ACK・マルチセル運用（P4: `src/p4_protocol.rs`）

### 1. AS2 受領境界、UN/EDIFACT D.96A `ORDERS`、ANSI ASC X12 `850`
- **生バイト列に対する MIC（Message Integrity Check）照合**:
  - `verify_as2_and_parse_*` は認証済みアダプターから渡された情報と `PartnerAgreement` を照合し、正規化前の**ペイロード原本**の SHA-256 MIC を定数時間比較します。成功時は検証済み封筒のみ返します。
  - 未認証のテナントヒント（`unauthenticated_tenant_hint`）は信頼せず、認証に使用したサーバー側の契約からテナントを決定します。
  - `Session::receive_verified_as2` は `order-v1` の原本の永続化と DB 受領コミット後にのみ未署名の肯定 MDN 情報を返します。`as2_mdn::LocalMdnSigner::receive_unsigned_order` は、この経路でコミット済みとなった受付に CMS 署名付き同期 MDN を生成します。同一原本の再受信は受領を再発行でき、異なる原本の同一キーは隔離されるため肯定 MDN を返しません。署名エラーでも受領コミットは残り、同一原本の再試行で署名をやり直せます。
  - **参照プロファイル**: 認証済み HTTPS アダプターから渡す、未署名・未暗号化・未圧縮の生ペイロードと SHA-256 同期 MDN の契約に限定します。`Received-content-MIC` は [RFC 4130 §7.3.1](https://www.rfc-editor.org/rfc/rfc4130.html#section-7.3.1) に従い MIME ヘッダーを含めず、ペイロード原本をハッシュします。AS2 ID は英数字・`.`・`_`・`-` のみ、Message-ID は山括弧で囲んだ `local@domain` 形式です。
- **ローカル HTTPS の `POST /as2`**:
  - `edi-local-gateway` の `development-test` のみで、所有者限定の認証 JSON に `as2` オブジェクトを追加すると有効になります。契約は 1 件で、`tenant` は `"a"` または `"b"`、`token` は既存の注文・ACK 用とは異なる 64 桁の小文字 16 進 Bearer トークン、`as2_from` と `as2_to` は契約上の ID です。`openssl`（OpenSSL 3 以降）、`certificate`（署名用 PEM）、`private_key`（所有者限定の PEM）は信頼済みの絶対パスを指定します。鍵・トークンは Git や CI に登録しません。
  - `AS2-From`、`AS2-To`、`AS2-Version: 1.0`、`Message-ID`、`Disposition-Notification-To`、`Disposition-Notification-Options` が必要です。AS2 ID は引用符付きでも送信できます。通知オプションは `signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha-256` を指定するか、対応する方式を含む候補のリストを指定します。本文は `application/edifact` または `application/edi-x12` の原本（最大 20 KiB）です。`Content-Transfer-Encoding: binary` は本文を変換せず受け付けますが、`Receipt-Delivery-Option` や HTTP の `Content-Encoding` は受け付けません。未署名の入力に MIC ヘッダーは要求せず、応答の MIC を原本から計算します。
  - `200` の署名付き MDN は輸送上の受領であり、業務受注の確定ではありません。競合時は `409`、保存・署名失敗時は `500` で、肯定 MDN を返しません。本番 mTLS、署名・暗号化・圧縮した受信、非同期／否定 MDN、Key Vault 鍵操作、実取引先との相互運用検証は対象外です。
- **UN/EDIFACT D.96A `ORDERS` および ANSI ASC X12 `850`（Purchase Order）の双方向サポート**:
  - **UN/EDIFACT D.96A `ORDERS`**（`parse_edifact_orders` / `format_edifact_orders`）: `UNB`, `UNH`, `BGM`, `CUX`, `QTY`, `PRI`, `UNT`, `UNZ` の各セグメントとトレーラ件数を厳密に検査します。
  - **ANSI ASC X12 `850`（004010/005010）**: 単一明細・単一トランザクションの限定プロファイルです。固定 106 バイトの ISA と ISA/GS/ST のバージョン・対応するトレーラを検査します。`format_x12_850_with_envelope` では ISA の交換 ID・管理番号と GS のアプリケーション ID・管理番号を別々に指定できます。
  - どちらも整数マイナー単位の `domain::Order` に正規化します。X12 の PO1 単価は通貨の主要単位の十進数として読み取り、端数は丸めません。

### 2. 4 軸分離 ACK 状態機械（`MultiAxisDeliveryTracker`）
EDI 運用において「HTTP 202 や AS2 MDN が返ったこと」と「相手先 ERP で受注が確定したこと」を混同しないよう、以下の 4 軸を独立して追跡します。
1. **トランスポート受領 ACK**（`AckAxis::TransportMdn(attempt)`）
2. **構文・機能 ACK**（`AckAxis::FunctionalContrl`: EDIFACT `CONTRL` / `AckAxis::FunctionalX12_997`: ANSI X12 `997`/`999`）
3. **業務 ACK**（`AckAxis::BusinessOrdrsp`: EDIFACT `ORDRSP` / `AckAxis::BusinessX12_855`: ANSI X12 `855` Purchase Order Acknowledgment）
4. **配送状態**（`DeliveryAxisState`）

- 再キューでは送信世代を変えず、`start_retry()` で進めます。旧世代の遅延 MDN を新しい試行に適用しません。再送開始前に肯定の MDN や下流 ACK を受け取れば再送を止めます。

### 3. マルチセル移行と受付制限
`CellControlPlane` は送信元の DB 書込・外部送信の双方のフェンスと差分のダイジェストを確認してから、ルーティング世代を更新します。`FairTenantScheduler` はテナント別の時間窓クォータと 20 KiB 上限を適用する受付制御で、配送順序や p99 は保証しません。

### 4. R12 負荷試験と証跡
正式判定には、事前に固定した計画と原ログを一度に検査する `edi-collect-capacity --qualify` を使います。`edi-check-capacity < observation.json` は別途集計した同一母集団のヒストグラムを診断するためのもので、原ログとの一致は検査できません。

| キー | 測定内容 |
| --- | --- |
| `offered_per_second` | 連続した秒ごとの投入件数（空の秒は 0）。3,600 秒以上、各秒 2,000 件以上。再送は新規投入に数えない。 |
| `payload_bytes` | 原本ペイロードのバイト長 → 件数。全件 20,480 バイト。 |
| `ingress_ms` / `processing_ms` | ゲートウェイ受付から永続受領まで（取引先ネットワークを除く）／永続受領から内部コミットまでの各ミリ秒 → 件数。p99 はそれぞれ 500 ms・5,000 ms 以下。 |
| `completed_by_cell` | セル名 → 内部処理完了件数。稼働セルは完了 0 件でも含める。複数セルで平均完了件数からの各セルの偏差が 15% 以下。 |

各ヒストグラム・セルの件数は投入総数と一致させ、測定環境・UTC 時間窓・原ログ・候補コミット SHA を併記してください。最小条件でも 720 万件、原本データだけで約 137 GiB を扱います。隔離した試験環境で、DB・原本ストア・WAL・ログ整列に必要な容量を別途確保してください。判定器は根拠となる入力を突合しますが、実測データであることは証明しません。`summarize_capacity_samples` とテストの合成データは容量試算・判定検証であり、HorizonDB の実測結果ではありません。ローカル PITR の結果も別の証跡です。月次 99.95% の可用性は運用 SLI とエラーバジェットで別途審査します。

**計測ログからの集計:** `edi-collect-capacity` は独立した投入・受領・処理コミットのエクスポートを突合します。各 NDJSON ファイルは `(tenant_id, message_key)` の ASCII 昇順で並べ、行ごとに同じ `message` オブジェクト（`run_id`、`tenant_id`、`message_key`、64 桁の小文字 16 進 `raw_sha256`）を含めます。対象は `order-v1` の一意な取引で、時間窓は 1〜3,600 秒、各行は改行を含めて最大 4,096 バイトです。

| ファイル | 追加フィールドと採取元 |
| --- | --- |
| `run.json` | `run_id`、`start_unix_us`、`window_seconds`、`active_cells`（完了ゼロのセルも含む）、`drivers`（例: `[{"driver_id":"load_a","tenant":"a","cell":"cell-a","rate_per_second":1000}]`）。各ドライバーは `active_cells` の要素と完全に一致する `cell` を 1 つ指定する。実行前に全ドライバーと時間窓を固定する。投入予定数は各ドライバーの毎秒件数 × 時間窓。 |
| `offers.ndjson` | `offered_unix_us` は HTTP ライブラリ呼び出し直前の時刻、`http_status` は応答コード（応答を得られない場合は `null`）。`http_timing.completed_unix_us` はヘッダー取得またはエラーをクライアントで観測した UTC 時刻、`elapsed_us` は呼び出しからその観測までの単調時計による所要時間。診断用で、容量判定には使わない。失敗分も落とさない。 |
| `receipts.ndjson` | 各行のトップレベルの `cell` は受領したゲートウェイの `EDI_R12_CELL_ID`。`accepted_unix_us`、`durable_unix_us`、`payload_bytes` はゲートウェイ受付と原本保存・受領コミット成功の時刻、および原本のバイト長。`ingress_elapsed_ns` は同じ区間を単調時計で測ったナノ秒の所要時間で、集計に必須。診断用の `phases_us` も記録する。 |
| `commits.ndjson` | `committed_unix_us`、`cell`。内部処理を実際にコミットした時刻とセル。投入窓の終了後に完了した取引も含める。常駐ワーカーの新規ログには診断用の `worker` も記録する。 |

計画確定時に `shasum -a 256 run.json`（または `sha256sum run.json`）でファイルの SHA-256 を計算し、原本と 64 桁の小文字 16 進ダイジェストを別々に保存します。同じ保存済みダイジェストを、全 `edi-r12-load`、`edi-r12-apply`、`edi-collect-capacity` プロセスの `EDI_R12_PLAN_SHA256` に設定します。各セルや試験後に再計算した値で置き換えないでください。未設定・不正形式・不一致は送信・処理・集計前に拒否されます。照合対象はファイルのバイト列なので、空白や改行だけの変更も不一致になります。

投入前に `cargo run --locked --release --bin edi-collect-capacity -- --check-plan run.json` で時間・レート・セル配分を事前確認します。成功時は何も出力しません。計画だけの確認であり、容量の合格ではありません。

全書き込みプロセスを停止してから、投入・受領・処理を種別ごとに結合・整列します。所有者限定の作業ディレクトリに新規出力名を指定してください。整列ツールは Python 3 と GNU/BSD `sort` を使い、出力先と同じファイルシステムに一時データを退避します。空き容量は各種別の原ログ合計の数倍を確保してください。原ログは変更せず、重複も取り除かないため、集計器が重複を検出できます。

```bash
python3 -B -m quality.sort_r12_logs offers.ndjson driver-a.offers.ndjson driver-b.offers.ndjson &&
python3 -B -m quality.sort_r12_logs receipts.ndjson RUN.cell-a.receipts.ndjson RUN.cell-b.receipts.ndjson &&
python3 -B -m quality.sort_r12_logs commits.ndjson RUN.cell-a.commits.ndjson RUN.cell-b.commits.ndjson &&
cargo run --locked --release --bin edi-collect-capacity -- --qualify \
  run.json offers.ndjson receipts.ndjson commits.ndjson > verdict.json
```

`--qualify` は投入の全件突合と判定条件を満たした場合にのみ結果 JSON を出力します。件数・p99 に加え、`run_id`、`plan_sha256`、UTC の開始・終了（`window_start_unix_us`／`window_end_unix_us`）、`completed_by_cell`、突合に使った 3 ログのバイト列に対する `log_sha256` を記録します。結果と一緒に計画・突合済みログを保管し、後から同じハッシュになることを確認してください。失敗時は非ゼロ終了するため、リダイレクト先のファイルが存在するだけでは合格としません。診断用のヒストグラムが必要なら、同じ原ログにオプションなしで集計器を実行します。

集計器は投入ログの `message_key` からドライバーを特定し、テナント、7 桁の連番（1 始まり）、投入予定秒を照合します。すべての集計モードで、受領・処理コミットの各行のトップレベルの `cell` はドライバーの計画上の `cell` と一致する必要があります。これらの項目がない旧計画や旧ログは拒否されます。ファイル名、セル一覧、他のログから推測して補完しないでください。予定ドライバーの欠落・重複・原本ハッシュ不一致・時系列逆転・`201` 以外の応答も拒否し、完了ゼロのセルは残して遅延をミリ秒へ切り上げます。同期された UTC 時計を使用し、計測境界と時計誤差を記録してください。クライアント往復時間や SQL のトランザクション開始時刻はコミット時刻の代用になりません。集計器は負荷を生成せず、時刻やログの真正性も証明しません。元ログとそのハッシュも別途保管してください。

**受領・処理ログの採取:** 隔離した試験でのみ、`edi-local-gateway` の JSON `POST /orders` と処理側の `edi-r12-apply`（単件処理では `edi-p2-apply`）に `EDI_R12_RUN_ID`、`EDI_R12_CELL_ID`、`EDI_R12_EVIDENCE_DIR` の 3 変数を設定します。保存先は所有者限定（`0700`）のローカルディレクトリの絶対パスです。各セルで実行 ID を共有し、計測対象の `message_key` は `<run_id>-` で始めます。

各プロセスは `RUN.CELL.receipts.ndjson` または `RUN.CELL.commits.ndjson` に追記します。受付は認証済み本文を読み終えた時点、永続受領と処理完了は各コミット成功がプロセスへ返った時点です。初回受領と成功した内部コミットだけを記録し、ログ障害で確定済み取引を再試行しません。障害のあった測定は不採用とし、欠損を補完しないでください。停止後にセル別ファイルを種別ごとに結合・整列し、投入側が別途記録した `offers.ndjson` と突合します。AS2・P3 診断／held 経路は対象外です。

`edi-r12-apply` は内部コミット直後に記録を作成し、有界キューから別スレッドで追記します。キューが満杯ならワーカーは待機し、ログは捨てません。正常終了はキュー内の全件の追記が成功した場合に限ります。異常停止では確定済み取引の未追記ログが残り得るため、全ワーカーの終了コードを確認し、欠損があれば試験を不採用にしてください。

R12 証跡を有効にしたゲートウェイも、DB コミット後に初回受領のログを有界キューに渡し、別スレッドで追記します。満杯時は空きを待ちます。全ドライバーの終了後、ゲートウェイを `SIGTERM` または `SIGINT` で停止し、キューの全件追記とログ同期を終えて終了コード `0` を返すまで待ってください。追記・同期の失敗は非ゼロ終了になります。異常停止や証跡欠損があった試験は不採用です。HTTP `201` は原本と DB 受領の確定を示し、診断ログの書き込み完了は示しません。

受付 p99 には `ingress_elapsed_ns` をミリ秒に切り上げた値を使います。この項目がない旧ログは、UTC 時刻の差で代用せず拒否します。処理遅延とキュー滞留には引き続き同期された UTC 時刻が必要です。`phases_us` は同じ単調時計による区間別の診断値です。`dispatch` は受付から DB 接続開始、`connection` は接続・テナント認可、`prepare` は注文解析とハッシュ計算、`raw_store` は原本保存、`receipt_commit` は DB 受領処理とコミットです。遅い受領は個々の行で内訳を比較し、区間別の p99 は足し合わせないでください。

初回の試験受領で証跡をキューに渡した `201` 応答には、ゲートウェイが `X-EDI-R12-Receipt-Timing` を付けます。ドライバーはこれを `http_timing.receipt_response_us` に記録します。`receipt_evidence` は永続受領の計測点から証跡の生成・キュー投入完了まで（満杯時の待ち時間を含み、別スレッドの追記時間は含みません）、`blocking_tail` はその後の DB 接続の終了などを含むブロッキング処理の残り、`resume_handler` は HTTP ハンドラーが再開するまでです。以前の同期版では `receipt_evidence` は追記完了まででした。単位は単調時計によるマイクロ秒で、応答の送信やクライアントでの観測までは測らず、容量判定には使いません。

ローカル原本保存では `phases_us.local_raw` に `raw_store` の内訳を記録します。`stage` は原本の検証から一時ファイルへの書き込みまで、`file_sync` はファイル同期、`publish` は上書きなしの公開と必要に応じた既存原本の照合、`tenant_dir_sync` は公開先（テナントまたは分割先）の同期、`root_dir_sync` は原本ルートの同期です。分割方式は初期化時に階層を同期し、公開時はファイルを追加したバケットだけを同期するため、`root_dir_sync` は `0` です。試験中は階層を変更しないでください。これらの値はスケジューリング待ちも含み、Blob Storage や旧ログにはなく、`raw_store` には加算しません。

macOS のローカル保存では、同期済みの一時ファイルをハードリンクで公開してから一時名を削除します。ハードリンク非対応時は従来方式に戻り、どちらも既存原本を上書きせず、受領コミット前に公開先を同期します。平坦方式では原本ルートも同期します。クラッシュで一時名が残ることはありますが、同期前に受領は確定しません。

常駐ワーカーの `worker.phases_us` は、処理に成功したリース取得試行の開始から内部コミットまでを単調時計で測ります。`claim_query` と `claim_commit` はリースの取得 SQL とコミット、`raw_load` と `prepare` は原本の読み込みと読み込み後の検証・解析、`business_sql` と `business_commit` は業務処理 SQL とコミットです。`worker.claim_started_unix_us` と `durable_unix_us` の差は、時計が同期している場合に限り取得前の待ち時間の目安になります。リース取得試行が受領時刻の記録より先に始まることもあり、負の差を処理遅延として扱いません。単件処理・旧ログでは `worker` はなく、容量判定には使いません。

`worker.since_previous` は、同じワーカープロセスの前回の証跡記録開始から今回の成功リース取得試行の開始までを単調時計で分解します。`previous_evidence_us` は前回の証跡の生成とキュー投入（満杯時の待機を含む）で、別スレッドの追記時間は含みません。`empty_attempts` / `empty_claim_us` は取得対象がなかった試行の回数・合計時間、`poll_sleep_us` はその後の待機、`other_us` は残りです。スケジューリング待ちも含み、同一プロセスの最初のコミットとこの計測の導入前のログにはありません。容量判定には使いません。

ローカル保存では `worker.local_raw_load_us` に `raw_load` の内訳を記録します。`open` はパス解決とファイルを開くまで、`read` は上限付き読み取りとファイルのクローズ、`verify` は原本サイズとハッシュの照合です。スケジューリング待ちも含むため、純粋なディスク I/O 時間ではありません。Blob Storage と旧ログではこの内訳はなく、`raw_load` に加算しません。

**試験データの投入:** `cargo build --locked --release --features partner-https --bin edi-r12-load` で事前にビルドし、`target/release/edi-r12-load run.json driver.json new-offers.ndjson > driver-summary.json` を実行します。所有者限定（`0600`）の `driver.json` には `driver_id`、`endpoint`（`https://127.0.0.1:PORT/orders`）、`ca_pem`（専用の信頼証明書 1 枚）、`token`（計画に記載したテナントの注文用 Bearer トークン）、`max_in_flight`（1〜1,024）のみを設定します。実行 ID、テナント、開始時刻（10 分以内の未来）、時間枠、投入レートは、ワーカーと集計器にも渡す同じ `run.json` から読み取ります。計画にないドライバーや、計画項目を重複指定した設定は送信前に拒否します。合成注文の固定長 20 KiB 原本以外は送信しません。

複数セルでは実行 ID・UTC 窓をそろえ、各ドライバーの `endpoint` には計画上の `cell` に設定したゲートウェイを指定します。ドライバー ID は一意とし、ASCII 英数字と `_` のみを使います。HTTP `201` 以外やタイムアウトも投入ログに残します。未送信の `skipped` は `skipped_by_reason` で時間枠を外れた `time_window` と、処理中の要求が上限に達した `in_flight_limit` に分けて記録します。再送や後続の秒への繰り越しはせず、1 件でも `201` が確認できない予定分があれば非ゼロ終了するため、その実行は合格扱いにしません。NDJSON は完了順なので、種別ごとに結合・整列してから突合してください。

HorizonDB 試験では、各セルの隔離ホストに `edi-local-gateway --azure-p2` とそのセルのドライバーを置き、ループバック HTTPS で接続します。開始時刻を固定する前にビルド、TLS、試験用 ID、writer と原本ストアへの接続を確認します。資格情報は証跡に含めず、承認済みの試験用 writer・ストア以外には投入しません。

投入スケジューラーは、HTTP 処理とは別のスレッドで、単調時計上の各スロット開始を待ちます。macOS では、OS が省電力のために複数のタイマーをまとめて起こす影響を抑えるため、`kqueue` のワンショットタイマーを使います。他の OS では通常のスレッドスリープを使います。いずれも起床時刻を保証するものではなく、期限は延長しません。`driver-summary.json` の `pacing` は、`time_window` をタスク投入前・実行開始前・リクエスト準備中の時間枠切れと、予定 UTC 秒外に分けます。初回スロットの起床の遅れ（`first_slot_wakeup_late_us`）と、全体の最大起床遅れ・完了済みタスク回収時間・タスク実行開始遅れ・リクエスト準備時間をマイクロ秒で記録します。これはクライアント側の計測で、実際のネットワーク送信時刻ではありません。投入ログの書き込みはスケジューラーと分離し、ログ用の有界キューが満杯になるか、書き込み・同期が失敗した場合は実行を失敗させます。

**試験注文を処理する常駐ワーカー:** 隔離したベンチマーク DB でのみ、DB 所有者が `psql -f db/migrations/0002_r12_ready_inbox.sql` をトランザクション外で適用します。`edi-r12-apply` は起動時に、PostgreSQL 17 上でこの部分インデックスが有効かつマイグレーションの定義と一致することを確認します。同名の別定義は拒否し、計測中にインデックス定義は変更しないでください。ゲートウェイと同じ 3 つの証跡変数に加えて `EDI_R12_PLAN_SHA256` を設定し、投入前から終了後の処理完了まで（最大 3,900 秒）動かしてください。

```text
edi-r12-apply --local a SOCKET_DIR RAW_ROOT RUN.json DRIVER_ID SECONDS
edi-r12-apply --azure-p2 a WRITER_FQDN DB_CA_PEM DB_UAMI_CLIENT_ID BLOB_ACCOUNT BLOB_UAMI_CLIENT_ID RUN.json DRIVER_ID SECONDS
```

Azure モードは `horizondb,azure-blob` 機能と `production-like` 設定が必要です。全ワーカーに、集計器へ渡すものと同じ事前確定済みの `RUN.json` を渡します。ワーカーは実行 ID を照合し、テナントと `EDI_R12_CELL_ID` が指定した `DRIVER_ID` の計画に一致することを確認します。`active_cells` にあるだけでは一致とみなしません。`<run_id>-<driver_id>-` に続く 7 桁の連番が `1` から `window_seconds × rate_per_second` までの注文だけを取得します。各プロセスは接続を再利用し、同じ対象に複数プロセスを配置できます。ロック中・未失効の行を飛ばし、処理・証跡エラーは非ゼロ終了します。期限後は新規リースを取りませんが、処理中の 1 件は完了することがあります。終了件数だけでは負荷試験の合格にならず、独立した全ログを集計器で突合します。

`SECONDS` は投入開始ではなくワーカーの処理ループ開始から数えます。60 分の試験で `3900` 秒を指定し、開始 120 秒前に処理ループへ入れば、計画終了後に 180 秒の残処理時間を確保できます。

**ローカル原本保存の 16 分割（任意）:** `development-test` の隔離 R12 試験でのみ使用します。新規の試験 DB と、既存の所有者限定ディレクトリ配下の未作成パス `NEW_RAW_ROOT` を指定してください。先に初期化を完了し、同じ原本ルートをゲートウェイと全ワーカーに指定します。

```text
edi-r12-apply --init-local-sharded NEW_RAW_ROOT
edi-local-gateway --r12-local-sharded SOCKET_DIR NEW_RAW_ROOT TLS_CERT_PEM TLS_KEY_PEM CREDENTIALS_JSON
edi-r12-apply --local-sharded a SOCKET_DIR NEW_RAW_ROOT RUN.json DRIVER_ID SECONDS
```

ゲートウェイとワーカーには同じ R12 証跡設定が必要です。初期化時に原本ルートとディレクトリ階層を同期します。原本は `<tenant>/<SHA-256 の先頭 1 桁>/<SHA-256>` に保存され、原本ファイルと公開先ディレクトリの同期後に受領を確定します。既存ルートは初期化できず、通常のゲートウェイと `--local` ワーカーは分割済みルートを拒否します。旧形式の移行や AS2 には使えません。初期化が中断した場合は再利用せず、別の新規パスで初期化してください。

**キュー滞留と WAL の証跡:** 容量判定の JSON とは別に、次の証跡を保存します。

```bash
cargo run --locked --release --bin edi-collect-capacity -- --queue-samples \
  run.json offers.ndjson receipts.ndjson commits.ndjson > queue.json
```

`queue.json` は投入窓の開始から終了時刻まで、1 秒ごとに、全セルの永続受領済み・内部コミット前の件数（`uncommitted`）と最古の滞留時間（`oldest_age_us`、空なら `null`）を再構成します。処理中も含み、未処理行のみの DB キューや瞬間最大値ではありません。`last_commit_unix_us` には投入窓終了後の完了も反映します。照合が不完全な場合は出力しません。

WAL は隔離環境の各 writer で投入前・試験中・処理完了後に採取します。writer ごとに新しいファイルを用意し、計画と同じ `run_id`、同じ接続先、一意の `writer_id` を指定して採取コマンドを繰り返します。採取と全件突合が終わったら、同じ実行の `queue.json` を渡して差分を作成します。

```bash
psql -XqAt -v run_id=r12-benchmark-01 -v writer_id=cell-a-writer 'service=r12_isolated_writer' \
  -f quality/r12_wal_sample.sql >> wal.cell-a.ndjson
python3 -B -m quality.r12_wal_delta queue.json wal.cell-a.ndjson > wal-delta.cell-a.json
```

差分ツールは全行の実行 ID を照合し、投入開始より前、投入窓内、投入終了と全セルの最終コミットの両方以降の標本を必須とします。writer ラベル・WAL タイムライン・起動時刻・統計リセット時刻の変化、スタンバイ、採取時刻の逆転や重複、LSN やカウンターの減少も拒否します。Lean リリースゲートはこれらの決定的な判定、入力のバイト上限と行末の改行、最初・最後の標本の差分を対象とします。厳密な JSON デコード、連続採取、writer ラベルや時計の真正性は証明しません。`pg_stat_wal` の累積カウンターは DB やテナント単位ではなく writer 全体で、反映は遅れることがあります。`wal_lsn_advance_bytes` は WAL の挿入位置の進みで、アプリ単独の WAL バイト数ではありません。CPU・I/O・費用・AI クォータの実測は別途必要です。

CI は `scripts/run-quality-gates.sh --pr` / `--nightly` でコマンド・結果・ログハッシュを記録します。候補コミットのクリーンなチェックアウトで `python3 -B -m quality.check_quality_gates --check-release-evidence DIR MANIFEST_SHA256` を実行すると、必要な nightly ゲートの全件合格とログ・ソース成果物のハッシュを照合できます。`DIR` に `manifest.json` と全ログを置き、`MANIFEST_SHA256` には信頼できる実行元から別途取得したマニフェストのダイジェストを指定してください。`invariants_verified` は必要ゲートが通過した不変条件を列挙します。この照合は Azure 実測や本番承認を代替しません。旧マニフェストは比較用に `quality/evidence/legacy-manifest.json` に保持しています。

---

## 4.2 Supply Chain Graph と AI ガバナンス境界（P5: `src/p5_graph_ai.rs`）

### 1. Supply Chain Graph の順序保証投影と会社間グラント（`INV-06`）
- **連続 Watermark とステージング再構築（`SupplyChainGraphProjection`）**:
  - 台帳イベント（`LedgerGraphEvent`）に順序欠番（Gap）がある間は `gap_buffer` に保持して `contiguous_watermark` を進めず、順序が揃った時点で投影します。
  - グラフが破損・遅延した場合は、`rebuild_tenant_from_ledger_and_switch` により確定済み台帳イベントからステージング領域へ再構築し、原子的に切り替えることができます（目標鮮度 p99 ≤ 60 秒）。
- **会社間グラントと即時失効（`CrossCompanyGrant`）**:
  - バイヤー・サプライヤー間のグラフ横断参照は、明示的なグラント（有効期限・許可注文 ID スコープ付き）が存在する場合のみ許可されます。管理者が `revoke_grant` を実行した瞬間から、当該グラントを用いた参照は `GrantRevoked` で即座に遮断されます。

### 2. HorizonDB AI / Copilot の安全境界（`INV-07`）
- **Fail-Open（基幹 EDI 非阻害）**:
  - `AiGovernanceBoundary::enrich_order_fail_open` は、AI 基盤がタイムアウト・障害・無効化状態であってもエラーを伝播させず `FallbackSkipped` を返し、基幹 EDI の受注・配送を一切止めません。
- **秘密情報フィルタと人間による CAS 承認必須化**:
  - `Bearer `, `SharedAccessSignature`, `password=`, `api_key=` 等の秘密パターンを含むプロンプトは AI 実行前に拒否されます。
  - AI が生成した候補クレーム（`CandidateClaim`）は隔離保持され、確定済みドキュメントの引用照合（Citations）と人間のレビュアーによる CAS 承認（`approve_candidate_claim`）を経ない限り `approved_claims` へ昇格しません。
- **Copilot 読取専用境界（`CopilotReadOnlyService`）**:
  - ポータル／Copilot からのツール呼び出しは `get_order_summary`, `search_tenant_chunks`, `get_graph_lineage` の読取専用 3 操作のみに制限され、`approve_claim`, `write_ledger`, `delete_document` 等の変更系操作はすべて `MutatingToolForbidden` で拒否されます。

---

## 4.3 本番リリース判定・3 者承認・段階カナリア統制（P6: `src/p6_readiness.rs`）

### 1. R01–R18 トレーサビリティマトリクスと地域 DR ゲート
- `TraceabilityMatrix::evaluate_release_readiness` は、基本設計 §10 に定義された全 18 項目（`R01`〜`R18`）の証跡状態を検査します。
- 基幹 EDI の必須項目（重大度 `P0`/`P1`）に 1 つでも未検証項目がある場合、リリースは `Blocked` となります。
- **地域 DR（`R10`）とグローバル単一リージョン構成の扱い**:
  - 米国・欧州・英国・APAC 等の任意のプライマリリージョンで単一リージョン構成として運用する場合は `DeploymentTopologyScope::SingleRegionPrimary`（または Japan East 向けの互換エイリアス `SingleRegionJapanEast`）を指定することで、P0/P1 の全必須項目が検証済みであれば `R10` を待機扱いとして通過させます。
  - 複数リージョン DR を必須とする構成（`DeploymentTopologyScope::RegionalDrRequired`）を指定した場合は、`R10` の実機証跡（RPO ≤ 900 秒、RTO ≤ 14,400 秒、4 系統照合）が揃うまで `RegionalDrUnverified` で確実にブロックされます。

### 2. 事業・セキュリティ・SRE の 3 者承認（`StakeholderApproval`）
本番展開を開始するには、以下の 3 ロールすべてによる署名付き承認が必要です。
- **Business（事業責任者）**、**Security（セキュリティ責任者）**、**Sre（SRE 責任者）** の 3 者がそれぞれ異なる Principal ID で承認していること。
- `TraceabilityMatrix::manifest_sha256(&plan)` は、`RolloutPlan` に指定した対象の `target_sha256`、トポロジー、P5 の有効／無効、全対象セルと最初のカナリアセル、候補・切戻し先のイメージ／SBOM／来歴、監視閾値を、地域 DR の測定値を含む全証跡とともにハッシュ化します。Azure の対象指紋は、末尾の `/` を除いた小文字のリソース ID（UTF-8）の SHA-256 とします。3 者が最新の証跡採取時刻より後に同一のハッシュを承認します。旧形式の承認は取り直してください。
- 判定器は承認記録の整合性を検査しますが、署名・承認者の権限・証跡の真正性は検証しません。デプロイ実行側でこれらを検証し、実際の展開先・構成から確認した計画を使ってください。保存済みの判定レポート JSON は監査用です。展開時は元の証跡と承認から再評価します。

**ファイルから照合する:** `plan.json` に `RolloutPlan`、`evidence.json` に `RequirementEvidence` の配列、`approvals.json` に `StakeholderApproval` の配列を置きます。各 JSON は 64 KiB 以下で、フィールド名・列挙値は [`src/p6_readiness.rs`](../../src/p6_readiness.rs) の定義に従います。`Verified` の証跡ごとに、レビュー済みの実ファイルを `artifacts/<artifact_sha256>` に保管します。ファイル名は記録された小文字 SHA-256（拡張子なし）です。作業者専用のディレクトリを使い、照合中は内容を変更しないでください。

```bash
cargo run --locked --bin edi-check-release-readiness -- \
  --manifest-sha256 plan.json evidence.json artifacts
cargo run --locked --bin edi-check-release-readiness -- \
  --check plan.json evidence.json approvals.json artifacts "$TARGET_SHA256" "$APPROVED_MANIFEST_SHA256"
```

両方のコマンドで実ファイルの SHA-256 を照合し、欠落・不一致・シンボリックリンクは拒否します。前者はハッシュを出すだけで、リリース可否の判定は行いません。後者には、実際の対象から別途取得した `TARGET_SHA256` と、承認時に信頼できる経路で保管した `APPROVED_MANIFEST_SHA256` を指定します。後者は整合した場合だけレポート JSON を出します。URI にはアクセスせず、証跡の真正性や測定内容の妥当性は別途確認が必要です。候補コミットの nightly 証跡照合、[P3 の来歴・SBOM 検証](../../labs/p3/release/README.md)、対象環境の実機確認、配備は別工程です。

### 3. 1 セル限定カナリア展開と自動停止・切戻し（`StagedRolloutController`）
リリースは全セル一括で行わず、以下の段階を踏みます。
1. **CanarySingleCell**: 現在の計画が承認済みの計画と完全に一致する場合のみ、指定された最初の 1 セルへの展開を許可し、最小観測期間（既定: 60 分）のテレメトリを監視。
2. **ExpandedMultiCell / FullProduction**: カナリア観測期間を無違反で通過した場合のみ、段階的に対象セルを拡大。
3. **HaltedAndRolledBack（自動停止・切戻し）**:
   - カナリアまたは展開中に ① p99 レイテンシ超過、② エラーバジェット Burn Rate 超過、③ 二重業務効果（`> 0`）、④ `UNKNOWN` 配送の無断再送（`> 0`）、⑤ 監査欠落（`> 0`）、⑥ セル移行フェンス違反（`> 0`）のいずれかが検知された場合、即座にロールアウトを停止し、承認済み計画の `rollback_bundle` へ切り戻します。

`start_canary` に対象セルで候補が稼働した時刻、`ingest_telemetry` に信頼できる受信時刻を UTC のエポックミリ秒で渡します。各 `CellTelemetrySample` は半開区間 `[window_start_epoch_ms, window_end_epoch_ms)` を持ちます。旧形式の `observed_duration_ms` だけでは受け付けません。カナリア開始前や受信時刻より後の観測、再送・重複した健全区間は加算しません。途中に空白があれば、次の健全区間から観測時間を数え直します。現在稼働中のセルからの違反だけが切戻しを起動します。実際の展開側は、テレメトリが候補リビジョンの完全で最新の観測であることを確認してから展開を拡大してください。

---

## 4.4 フレームワーク導入管理者向け：実本番移行時の最終チェックリスト

### Lean 証明と実装照合ゲート

正規の 8 不変条件（`INV-01`〜`INV-08`）すべてで、Lean モデルの証明と実装照合を必須にします。[トレーサビリティ一覧](../../quality/invariants-traceability.json)に各 ID の必須定理とテストを明記しています。固定した Lean ツールチェーンで所定の定理の型を確認し、未証明や公理への依存があれば不合格にします。

正規の 8 不変条件については、Rust とマイグレーション適用済みの PostgreSQL 17 で、永続化成功・拒否を含む注文 111 件、台帳遷移 116 件、配送遷移 202 件を nightly で照合し、Rust API ではグラフ 44 件、AI ポリシー 70 件を照合します。数値は下限です。コマンドが成功しても、証跡の欠落・スキップ・件数不足・重複があれば、実行時と保存済み証跡の検証時の両方で不合格にします。

[Lean 対象台帳](../../quality/lean-scope.json)は、アプリケーションとオフライン運用の決定的な契約、および対応する実装パスを証明の登録とは独立して管理します。対象になる契約を新たに特定したら、証明・照合が未実装でも台帳に追加してください。夜間マニフェストに必須・検証済み ID と対象実装ファイルすべてのハッシュを記録し、未検証の ID が一つでもあればリリース判定は不合格です。候補コミットに対し、変更のないチェックアウトで実行・合格した証跡のみを計上します。

カバー率は契約群の割合であり、Rust・SQL の全経路や Azure 実環境を証明するものではありません。`INV-08` では Lean が配送確定・中断のモデル上の遷移を証明し、TLC が公平性と配送確定に関する所定の仮定の下で有界の進行性を別途検査します。台帳には実行時・実環境で別途検証すべき境界も明記しています。契約・モデル・実装照合を揃えて更新し、変更前の証跡は流用しないでください。

### フレームワークの仮リリース

仮リリースは P0〜P6 の参照実装、IaC の例、検証手順を評価用に配布するものです。[ローカルのクイックスタート](../../README.ja.md#クイックスタートローカル検証)は使い捨ての PostgreSQL 17 と合成データを使うため、Azure やディスク暗号化セット（DES）は不要です。

nightly に合格したコミットのクリーンなリポジトリルートで、信頼できる実行元から別途取得したマニフェストの SHA-256 を指定します。出力には、親ディレクトリが存在するチェックアウト**外**の新規ディレクトリを指定してください。

```bash
python3 -B -m quality.package_framework_prerelease \
  --evidence-dir "$EVIDENCE_DIR" --manifest-sha256 "$MANIFEST_SHA256" \
  --output-dir "$OUTPUT_DIR"
```

ソース、照合済みの nightly マニフェストとゲートログ、`prerelease.json`、`SHA256SUMS` が生成されます。公開やクイックスタートの実行は行いません。配布前に `SHA256SUMS` を照合し（Linux は `sha256sum -c`、macOS は `shasum -a 256 -c`）、Git メタデータのない展開済みソースからクイックスタートを実行してください。

- 配布物には仮リリースであることを明記し、ソースのコミットとアーカイブの SHA-256、合格した nightly の対象コミットとマニフェストの SHA-256、既知の制約を記録します。nightly の証跡は実行対象のクリーンなコミットで照合します。その後に文書だけを更新した場合は両コミットを記録し、実行コード・依存関係・設定・IaC・試験定義に差分がないことを確認します。後続のコミットで nightly を実行したとは扱いません。
- HorizonDB R12 は実測で合格するまで **未検証** と明記します。Bastion を使う R12 試験構成の承認済み DES は、その構成で試験するための入力であり、ソース配布の条件ではありません。仮リリースは試験の開始条件や本番ゲートの免除ではなく、ローカル検証や過去のラボ結果も、今回の Azure 容量・実取引先との相互運用・配備承認の証明にはなりません。

### 本番導入前の確認

候補コミット自体の品質証跡、対象構成の R01〜R18 証跡、上記の 3 者承認を揃え、候補・切戻し先の OCI イメージと来歴・SBOM を検証します。[R12](#4-r12-負荷試験と証跡)は承認済みの隔離 HorizonDB 環境で実測し、実環境でカナリア、送信遮断、切戻しを確認します。AS2 を使用する場合は本番経路への統合と取引先との相互運用を別途検証してください。そのうえで、以下の環境固有の設定を実施・確認します。

- [ ] **対象環境のディスク暗号化と Azure Policy の適用**
  - マネージドディスクに顧客管理キーが必要な環境では、組織承認済みの DES を参照するか、組織が定める自動割り当てを使用する。配備時に適用範囲・リージョンを確認し、DES のマネージド ID が対象の有効なキーを利用できることと、キーの可用性を確認する。使用開始前に、対象ディスクの暗号化方式と DES ID、および対象 VM のホスト暗号化を実構成から読み戻す。必要な設定が未確定・未検証なら開始せず、顧客管理キーが必須の箇所をプラットフォーム管理キーで代用しない。Blob やデータベース固有のキー要件はそれぞれの管理者と確認する。
- [ ] **閉域接続、Defender for Storage、診断設定の確認**
  - [配備ガイド](02-deployment-and-network.md)に沿って Private Link、DNS、TLS、最小権限の Entra アクセスを確認する。非同期で追加される ID、権限、Event Grid リソース、Storage のネットワーク規則を含めて Defender の実適用範囲と承認済み診断先を確認する。未承認のデータ経路や宛先があれば停止し、Defender の無効化やポリシー回避で進めない。
- [ ] **本番 GitHub リポジトリと Entra OIDC フェデレーションの設定**（[`labs/p3/release/README.md`](../../labs/p3/release/README.md)）
  - 組織の正規 GitHub リポジトリの Protected Environment（承認者設定）と、本番デプロイ用 UAMI の Federated Credential（subject/issuer/audience）を紐付け、本番 ACR への署名済みイメージ昇格を有効化する。
- [ ] **実取引先エンドポイントと本番 mTLS / AS2 証明書の登録**（[`labs/p3/secret-rotation/README.md`](../../labs/p3/secret-rotation/README.md)）
  - 取引先と合意した接続先 URL/IP、AS2 Identifier、および商用 CA 発行の証明書を本番 Private Key Vault に登録し、切替窓口で疎通を確認する。
- [ ] **本番 WORM ストレージの保持期間設定と外部監視ホストの接続**（[`labs/p3/audit-worm/README.md`](../../labs/p3/audit-worm/README.md)）
  - 法令・契約に基づく保持期間で WORM コンテナをロックし、独立した監視ホストから定期読戻しタイマーと収集欠落アラートを有効化する。
- [ ] **実当番（On-Call）通知チャネルの接続**（[`labs/p3/audit/sql-queue/README.md`](../../labs/p3/audit/sql-queue/README.md)）
  - 監査通知キューまたは承認済み国内配信経路を運用チームのページング／インシデント管理基盤へ接続し、実当番による署名付き ACK 手順を運用開始する。
- [ ] **（将来オプション）Japan West GA 後の地域 DR 実証**
  - 国内第 2 リージョンで HorizonDB が GA となり、地域 DR を要件に含める場合は、別リージョンへの復元・4 系統照合（目標 RPO ≤ 900 秒 / RTO ≤ 14,400 秒）を実測した上で `DeploymentTopologyScope::RegionalDrRequired` を有効化する。
