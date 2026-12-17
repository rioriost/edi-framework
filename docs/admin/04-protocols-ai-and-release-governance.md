# 4. プロトコル拡張・Supply Chain Graph / AI 統制・本番リリース判定ガイド

**[English](en/04-protocols-ai-and-release-governance.md)** | **日本語**

本書は、P4（AS2 / UN/EDIFACT / ANSI X12 プロトコル・マルチセル移行・容量評価）、P5（Supply Chain Graph と HorizonDB AI ガバナンス境界）、および P6（R01–R18 受入判定・3 者承認・段階カナリアリリース統制）の管理・運用方法と、実本番環境へ適用する際の最終チェックリストを説明します。

---

## 4.1 国際プロトコル（AS2 / UN/EDIFACT / ANSI X12）・4 軸 ACK・マルチセル運用（P4: `src/p4_protocol.rs`）

### 1. AS2 受領境界、UN/EDIFACT D.96A `ORDERS`、ANSI ASC X12 `850`
- **生バイト列に対する MIC（Message Integrity Check）照合**:
  - `verify_as2_and_parse_*` は認証済みアダプターから渡された情報と `PartnerAgreement` を照合し、正規化前の**ペイロード原本**の SHA-256 MIC を定数時間比較します。成功時は検証済み封筒のみ返します。
  - パートナーヘッダに含まれる未認証のテナントヒント（`unauthenticated_tenant_hint`）は信頼せず、必ずサーバー側の認証済み契約（`PartnerAgreement`）からテナントを決定します。
  - `Session::receive_verified_as2` は現行の `order-v1` の範囲で、原本の永続化と DB 受領コミット後にのみ未署名の肯定 MDN 情報を返します。同一原本の再受信は再受領扱い、同一キーの異なる原本は隔離します。MIME/CMS での認証・署名・ワイヤー MDN の生成は外部アダプターの責務で、ここには実装されていません。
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
`cargo run --locked --bin edi-check-capacity < observation.json` は `evaluate_capacity_benchmark` の判定を実行し、不足・不合格なら非ゼロで終了します。入力は同一の一意な取引集合を集計した JSON です。

| キー | 測定内容 |
| --- | --- |
| `offered_per_second` | 連続した秒ごとの投入件数（空の秒は 0）。3,600 秒以上、各秒 2,000 件以上。再送は新規投入に数えない。 |
| `payload_bytes` | 原本ペイロードのバイト長 → 件数。全件 20,480 バイト。 |
| `ingress_ms` / `processing_ms` | ゲートウェイ受付から永続受領まで（取引先ネットワークを除く）／永続受領から内部コミットまでの各ミリ秒 → 件数。p99 はそれぞれ 500 ms・5,000 ms 以下。 |
| `completed_by_cell` | セル名 → 内部処理完了件数。稼働セルは完了 0 件でも含める。複数セルで平均完了件数からの各セルの偏差が 15% 以下。 |

各ヒストグラム・セルの件数は投入総数と一致させ、測定環境・UTC 時間窓・元の集計ログ・コミット SHA を併記してください。評価器は入力の整合性を検査しますが、実測データであることは証明しません。`summarize_capacity_samples` とテストの合成データは容量試算・判定検証であり、HorizonDB の実測結果ではありません。ローカル PITR の結果も別の証跡です。月次 99.95% の可用性は運用 SLI とエラーバジェットで別途審査します。

CI は `scripts/run-quality-gates.sh --pr` / `--nightly` でコマンド・結果・ログハッシュを記録します。マニフェストの `invariants_verified` はクリーンなコミットで必要ゲートがすべて通過した項目だけを列挙し、リリース可否や Azure 実測を示しません。旧マニフェストは比較用に `quality/evidence/legacy-manifest.json` に保持しています。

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
- `TraceabilityMatrix::evaluate_readiness` は、基本設計 §10 に定義された全 18 項目（`R01`〜`R18`）の証跡状態を検査します。
- 基幹 EDI の必須項目（重大度 `P0`/`P1`）に 1 つでも未検証項目がある場合、リリースは `Blocked` となります。
- **地域 DR（`R10`）とグローバル単一リージョン構成の扱い**:
  - 米国・欧州・英国・APAC 等の任意のプライマリリージョンで単一リージョン構成として運用する場合は `DeploymentTopologyScope::SingleRegionPrimary`（または Japan East 向けの互換エイリアス `SingleRegionJapanEast`）を指定することで、P0/P1 の全必須項目が検証済みであれば `R10` を待機扱いとして通過させます。
  - 複数リージョン DR を必須とする構成（`DeploymentTopologyScope::RegionalDrRequired`）を指定した場合は、`R10` の実機証跡（RPO ≤ 900 秒、RTO ≤ 14,400 秒、4 系統照合）が揃うまで `RegionalDrUnverified` で確実にブロックされます。

### 2. 事業・セキュリティ・SRE の 3 者承認（`StakeholderApproval`）
本番展開を開始するには、以下の 3 ロールすべてによる署名付き承認が必要です。
- **Business（事業責任者）**、**Security（セキュリティ責任者）**、**Sre（SRE 責任者）** の 3 者がそれぞれ異なる Principal ID で承認していること。
- 全員の承認が同一の証跡マニフェスト SHA-256（`evidence_manifest_sha256`）に束縛されており、かつ最終証跡採取時刻より後に署名されていること。

### 3. 1 セル限定カナリア展開と自動停止・切戻し（`StagedRolloutController`）
リリースは全セル一括で行わず、以下の段階を踏みます。
1. **CanarySingleCell**: 最初の 1 セルのみに署名済みコンテナ digest を配備し、最小観測期間（例: 60 分）のテレメトリを監視。
2. **ExpandedMultiCell / FullProduction**: カナリア観測期間を無違反で通過した場合のみ、段階的に対象セルを拡大。
3. **HaltedAndRolledBack（自動停止・切戻し）**:
   - カナリアまたは展開中に ① p99 レイテンシ超過、② エラーバジェット Burn Rate 超過、③ 二重業務効果（`> 0`）、④ `UNKNOWN` 配送の無断再送（`> 0`）、⑤ 監査欠落（`> 0`）、⑥ セル移行フェンス違反（`> 0`）のいずれかが検知された場合、即座にロールアウトを停止し、直前の既知の正常な署名済み digest（`previous_signed_digest`）へ自動ロールバックします。

---

## 4.4 フレームワーク導入管理者向け：実本番移行時の最終チェックリスト

本リポジトリのフレームワーク実装（P0〜P6 のコア実装・IaC・検証スイート・閉域/HA/PITR 実機実証）はすべて完了しています。管理者が自組織の本番環境を立ち上げる際は、以下の**環境固有の外部接続・組織設定**を実施してください。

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
