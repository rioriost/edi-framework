# 1. アーキテクチャとテナント分離方式の選定ガイド

**[English](en/01-architecture-and-tenancy.md)** | **日本語**

本書は、本フレームワークを用いて Azure HorizonDB ベースのマルチテナント EDI システムを構築する管理者に向け、セル（Cell）アーキテクチャ、システム不変条件（`INV-01`〜`INV-08`）、およびテナント分離方式（`shared_rls` と `database_per_tenant`）の選定・設定方法を説明します。

---

## 1.1 セル（Cell）アーキテクチャの全体像

本フレームワークは、単一の巨大データベースクラスターによる単一障害点（SPOF）やノイジーネイバー問題を回避するため、**Cell（または Deployment Stamp）** を独立した配備・障害隔離・運用の単位とします。

```mermaid
flowchart LR
  P[取引先 / ERP] <--> G[Gateway: HTTPS / AS2]
  C[Control Plane: Entra ID / Routing Epoch] --> G
  G --> I[Ingress / Broker Worker]
  subgraph Cell[Data Plane Cell / Stamp]
    B[(Azure Blob: Immutable Raw Store)]
    I --> D[(HorizonDB PG17 Writer: Inbox / Business / Outbox)]
    W[Rust EDI Workers] <--> D
    D --> O[Outbox Relay]
    O --> S[Azure Service Bus Premium]
    S --> E[Delivery Workers]
    S --> J[Graph / AI Projection Workers]
    J --> H[(Supply Chain Graph / AI Governance Boundary)]
  end
  G --> B
  E --> P
  V[Private Key Vault / Monitor / Private Link + DNS] -.-> Cell
```

### 各コンポーネントの役割と責任分界

| レイヤー | コンポーネント | 実装配置 | 責務 |
|---|---|---|---|
| **ドメイン・コア** | Rust コアライブラリ | `src/domain.rs`, `src/pipeline.rs` | 純粋関数によるフォーマット検証（上限 1 MiB / AS2 20 KiB）、10 進マイナー単位（整数）での金額計算、状態遷移、重複・改ざん判定 |
| **原本保管（Raw Store）** | Azure Blob Storage（WORM / バージョン管理） | `src/raw.rs`, `src/azure_blob.rs` | 署名検証（AS2 MIC 等）に必要なワイヤー上の生バイト列を受領 ACK 前に不変保存し、SHA-256 ダイジェストを台帳と照合 |
| **台帳・業務正本** | Azure HorizonDB（PostgreSQL 17） | `db/migrations/`, `src/horizondb.rs` | `edi.inbox`（受領重複抑止）、`edi.orders`（業務適用）、`edi.outbox`（送信要求）、`edi.deliveries`（配送状態・ACK 相関）を単一 ACID トランザクションで管理 |
| **非同期ブローカー** | Azure Service Bus Premium | `src/broker.rs`, `src/bin/edi-p2-broker.rs` | Transactional Outbox からの配送要求中継。ブローカー単体を正本にせず、DB 台帳の CAS（Compare-And-Set）で冪等性を保証 |
| **外部配送** | HTTPS / AS2 配送ワーカー | `src/bin/edi-p2-dispatch.rs`, `src/p4_protocol.rs` | 取引先エンドポイントへの送信と 4 軸 ACK（トランスポート・構文・業務・配送確認）の記録 |
| **監査・復旧監視** | SQL オブザーバー / WORM エクスポーター | `src/bin/edi-p3-sql-observer.rs`, `labs/p3/` | 閉域環境での DB カタログ権限監査、ロック済み WORM Blob への監査証跡転送、ゾーン HA 切替・同一リージョン PITR 照合 |

---

## 1.2 フレームワークが保証する 8 つの不変条件（`INV-01`〜`INV-08`）

管理者がセルを追加・移行・復旧する際、以下の 8 つの不変条件が SQL 制約・Rust 型システム・形式仕様（`spec/lean/`, `spec/tla/`）によって強制されます。

| ID | 不変条件 | 運用上の意味 |
|---|---|---|
| **INV-01** | **テナント認可** | 許可のないテナントは読み取り・業務適用ができない。認証済みの主体からテナントを解決し、DB 層でも `FORCE ROW LEVEL SECURITY` または専用 DB の ACL で分離する。 |
| **INV-02** | **業務効果の一意性** | 再配信や並行処理があっても、同じ論理メッセージまたは業務キーで二重に業務効果をコミットしない。 |
| **INV-03** | **業務効果・Outbox・監査の原子性** | 業務効果、Outbox、監査レコードは同時に確定し、ロールバック時は部分的な記録を残さない。 |
| **INV-04** | **有効なフェンスと正当な状態遷移** | 古い、または期限切れのクレームでは業務適用できない。非冪等先への `UNKNOWN` 配送は自動再開しない。 |
| **INV-05** | **数量・金額の厳密なマッピング** | 受理した注文の数量を保持し、金額を定義済みの範囲内で厳密に計算する。 |
| **INV-06** | **Supply Chain Graph の台帳従属性とグラント即時失効** | グラフ投影は確定済み台帳イベントからのみ順序保証付き（連続 watermark）で構築され、会社間共有グラント失効時は即座に参照を遮断する（`src/p5_graph_ai.rs`）。 |
| **INV-07** | **AI の非同期・助言限定・Fail-Open 境界** | AI 推論は基幹 EDI トランザクションから分離され、AI 障害時も受注・配送は継続する。AI の候補クレームは人間の CAS 承認なしに正本へ反映されない（`src/p5_graph_ai.rs`）。 |
| **INV-08** | **進行または明示的な結果** | 所定の進行条件の下で配送を終端状態または手動対応状態へ進める。結果不明時は自動再送せず、照合に回す。 |

ID は [設計書](../horizondb-edi-design.md) と [リリース用トレーサビリティ](../../quality/invariants-traceability.json) に準拠します。原本永続化後の ACK、ハッシュ不一致の隔離、秘密値を含まない改ざん防止監査出力は別途必要な制御です。構築先に依存する部分は実環境で設定・確認してください。

---

## 1.3 テナント分離方式の選定（`shared_rls` vs `database_per_tenant`）

本フレームワークはデプロイメント単位で 2 つのテナント分離モデルをサポートしています。**既定値は `shared_rls`** です。

| 比較項目 | `shared_rls`（既定・共有 DB + RLS） | `database_per_tenant`（Stamp 専用 DB 方式） |
|---|---|---|
| **推奨ユースケース** | 標準的なマルチテナント SaaS 運用（中〜小規模テナントの集約、低コスト運用） | 金融・公共・大企業など、DB カタログおよびストレージコンテナ単位の物理的な境界が契約上求められる環境 |
| **データベース構成** | 単一 DB（`edi_p2`）内の全テーブルに `ENABLE` / `FORCE ROW LEVEL SECURITY` を適用 | テナントごとに専用 DB（`edi_dbt_a`, `edi_dbt_b`, ...）を作成し、`CONNECT` 権限を当該テナント専用ロールのみに付与（内部でも RLS を二重適用） |
| **Entra Managed Identity** | テナント別 UAMI が同一 DB に接続し、トランザクション内で `SET LOCAL edi.tenant_id = session_user` を実行 | テナントごとに DB 用・Blob 用・Service Bus 送受信用に完全分離された UAMI（2 テナント Stamp で計 10 個の UAMI）を割当 |
| **Blob Storage 分離** | テナントプレフィックスまたはスコープ付きアクセス | テナント専用 Blob コンテナ + テナント専用 Storage UAMI |
| **IaC テンプレート配置** | `infra/`（および `labs/p2-e2e/`） | `deployments/database-per-tenant/infra/` |
| **DB マイグレーション** | `db/migrations/0001_p2_edi.sql` | `db/migrations/0001_stamp_databases.sql` + `db/migrations/0001_stamp_edi.sql` |

### 設定方法（Rust ワーカー / CLI）

Rust ランタイムは `src/tenancy.rs` の `TenancyMode` により分離方式を切り替えます。

1. **既定（`shared_rls`）で起動する場合**:
   - 環境変数 `EDI_TENANCY_MODE` を未設定、または `EDI_TENANCY_MODE=shared_rls` に設定します。
   - 接続先データベースは `edi_p2`（ローカル試験時は `edi_local`）に固定されます。
2. **Stamp（`database_per_tenant`）で起動する場合**:
   - 環境変数 `EDI_TENANCY_MODE=database_per_tenant` を明示設定します。
   - `TenancyMode::DatabasePerTenant` が選択され、認証済みテナントロール（`edi_tenant_a` / `edi_tenant_b`）に対応する専用データベース（`edi_dbt_a` / `edi_dbt_b`）へ接続先が自動解決されます。

> **重要（管理者向け制約）**:  
> 同一デプロイメント内での `shared_rls` と `database_per_tenant` の暗黙混在はサポートしていません。方式はデプロイメント（セル / Stamp）構築時に選択してください。詳細な ADR は [`docs/edi-horizondb-database-per-tenant.md`](../edi-horizondb-database-per-tenant.md) を参照してください。
