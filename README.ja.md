# MyIRTeam — Agent-neutral Windows DFIR Workspace

[English](README.md) | [繁體中文](README.zh-TW.md) | 日本語

[![MyIRTeam MCP server on Glama](https://glama.ai/mcp/servers/9-Security/MyIRTeam/badges/score.svg)](https://glama.ai/mcp/servers/9-Security/MyIRTeam)

証拠を中心に据え、**特定の AI エージェントランタイムに依存しない** Windows フォレンジック
ワークスペースです。MCP サーバーは範囲を限定した証拠収集とオフライン解析を担当し、呼び出し側の
AI が因果分析、反証、リスク評価、レポート作成を担当します。stdio MCP に接続できれば、Claude、
Codex、Cursor、AGY、独自エージェントのいずれでも同じコア機能を利用できます。

ランタイム共通の最小エントリポイントは [`BOOTSTRAP.md`](BOOTSTRAP.md)、エージェント共通の
運用契約は [`AI_AGENT_GUIDE.md`](AI_AGENT_GUIDE.md)、機械可読な機能一覧は
[`agent-manifest.json`](agent-manifest.json)、MCP 設定の出発点は
[`mcp-config.example.json`](mcp-config.example.json) です。[`AGENTS.md`](AGENTS.md) は
この形式に対応するエージェントの入口であり、[`.agents/`](.agents/) は任意の AGY アダプターで
あってコア依存ではありません。

> 他のドキュメントの言語：すべて英語です。`AI_AGENT_GUIDE.md`、`AGENTS.md`、`PORTABLE.md`、
> `DEPLOYMENT_CHECKLIST.md`、`PRIVACY.md`、`VALIDATION.md`、`ir-collect-mcp/DESIGN.md`、`mcp-server/`、`artifact-forensic-mcp/`、`examples/evtx-demo/` の README、
> `usb-collect/` のマニュアルには繁体字中国語訳（`*.zh-TW.md`）もあり、`.agents/` の AGY アダプターの訳は
> [`docs/zh-TW/agents/`](docs/zh-TW/agents/agents.md) にあります。`tests/test_translations.py` が整合を確認します。

## なぜ MyIRTeam か

AI エージェントはどのアナリストよりも速くログやアーティファクトを読めますが、
インシデント調査で難しいのは速さではありません。結論を推測するエージェント、
侵害されたホストに触れるエージェント、主張の根拠を示せないエージェントは、
最終的にレポートに署名するアナリストの負担を増やすだけです。MyIRTeam はその逆を
軸にしています。手間のかかる収集・解析・相関はエージェントに任せ、すべての主張を
証拠までたどれるようにし、判断はアナリストが持ち続けます。

### 基本理念

| 原則 | 実際の運用 |
|---|---|
| **証拠優先、手がかりは結論ではない** | MCP ツールは事実・来歴・手がかりだけを返します。因果分析は呼び出し側の AI が行い、各結論を `CONFIRMED`、`LIKELY`、`UNCONFIRMED`、`CONTRADICTED`、`NOT_OBSERVED` のいずれかで示し、反証と制約を添えます。YARA や Hayabusa の検知は確認すべき手がかりであり、結論ではありません。 |
| **証拠を損なわない** | ライブツールは読み取り専用です。不審なファイルを実行・変更・隔離・アップロードすることはありません。ホストを変更する収集は既定で無効で、デプロイ時のフラグ、明示的な確認、人による承認の 3 つのゲートを通ります。 |
| **検証可能な保管の連鎖** | すべての応答は ID、スナップショット、状態、制約、来歴を持つ Evidence Envelope です。各ツール呼び出しはハッシュチェーン付き台帳に記録され、応答に含まれるアンカーをホスト外に保管すれば、台帳全体の書き換えを検出できます。 |
| **お願いではなく仕組みで強制** | 安全ルールはプロンプトだけでなくコードと設定にも組み込まれています。拒否コード、パスの許可リスト、サイズと圧縮率の上限、そして調査中にシェル・書き込み・証拠の直接読み取りをブロックする Claude Code フックです。 |
| **エージェント非依存でオープン** | MCP に対応するエージェント（Claude、Codex、Cursor、AGY、独自実装）であれば、同じツール、機械可読なワークフロー、証拠契約を利用できます。プロセスが特定ベンダーに縛られません。 |
| **現場のための設計** | USB キットでエンドポイントでは収集のみを行い、エンドポイントには何もインストールしません。分析はラボで行い、被害ホスト上で AI は動きません。分析ワークスペースはフォルダーごと持ち運べ、Python と MCP SDK があればオフラインで実行できます（[`PORTABLE.md`](PORTABLE.md) を参照）。 |

### 想定する利用者

エンドポイントのアラートを一次・二次対応する SOC L1/L2 アナリスト、Windows ホストを
扱うインシデントレスポンダーと DFIR 担当者、顧客をまたいで再現性と監査性のある
手順を必要とする MSSP チーム、そして「AI が調査を乗っ取らずに支援する方法」を示したい
教育者です。

### これは何ではないか

EDR でもウイルス対策ソフトでも、結論を自動で出すエンジンでもありません。訓練を
受けたアナリストの代わりではなく、より速く、より安全に、より記録の残る形で働くため
の道具です。封じ込めや報告に使う前に、結果は人が確認する必要があります。

## 5 分で試す

[合成デモケース](examples/demo-case/README.md)では、架空の 2 ホストにまたがる侵入
（マクロ文書、エンコードされた PowerShell、スケジュールタスク、サービスアカウントによる
横展開、新規サービス）を、`9SEC_EvidW.exe` や実際の証拠なしに、どの OS でも一通り
体験できます。エージェントの結果は[レポート例](examples/demo-case/example-report.md)と
比較してください。レポート例は全ワークフロー共通の
[調査レポートテンプレート](templates/report-template.md)に沿っています。

[EVTX デモ](examples/evtx-demo/README.md)（英語）は、実際の横展開を記録した公開ログでの
実行記録です。調査レポート、MCP ツールを迂回して証拠を読もうとして拒否された試み、
それらの呼び出しに対する hook の応答、そして実行時の保全記録（ledger）の検証結果
（1 文字の改ざんも検出）を収めています。

## エージェント非依存のコア

```text
任意の MCP 対応 AI エージェント
        │
        ├─ myirteam-core MCP  → 決定的な意図判定、機能、スキーマ、機械可読ワークフロー
        ├─ local-forensic MCP → Windows ライブホストの読み取り専用トリアージ
        ├─ ir-collect MCP     → 収集済みアーティファクトの詳細解析と相関分析
        └─ artifact-forensic  → 許可リスト内の単体／ZIP メンバーに対する EZ Tools、Hayabusa、capa、YARA のリード
                │
                └─ facts / provenance / leads → 呼び出し側 AI が判断
```

- AGY のスラッシュコマンド、ロールシステム、内部状態は不要です。
- `@shar` は AGY アダプターが引き継いでいる SOC 因果分析のエイリアスです。他のエージェントは
  同じ推論段階を直接実行します。
- アダプターは UI やコマンド名を変更できますが、MCP の証拠境界と「リードは判定ではない」という
  原則は変更できません。

`myirteam-core` はクロスプラットフォームの読み取り専用ディスカバリーサーバーで、
`get_bootstrap_instructions`、`resolve_investigation_intent`、
`get_project_capabilities`、`get_workflow`、`get_evidence_schema`、`get_report_template`
（全ワークフローの最終レポートが使う[調査レポートテンプレート](templates/report-template.md)）、
レポートで評価済みの IoC を TLP 付きの STIX 2.1 バンドルまたは CSV に変換して SIEM や脅威インテリジェンス
プラットフォームへ渡す `export_iocs` を提供します。ライブ
ホストや証拠パスは読みません。リゾルバーは manifest とパラメータの有無だけでワークフローを選び、
パスを開くことはありません。プロジェクトファイルを直接読めないエージェントでも、MCP 経由で
同じ契約を取得できます。

4 つのサーバーはすべて MCP 初期化時の `instructions` で共通のエントリポイントと迂回禁止
ルールを宣言します。ワークスペースのドキュメントを自動で読み込まないクライアントでも、最低限の
運用指示を受け取れます。

`local-forensic`、`ir-collect`、`artifact-forensic` のすべてのツールは、既定で
`response_format="evidence_v1"` を返します。証拠 ID、スナップショット、ステータス、エラー、
制約、来歴（provenance）が統一された形式です。`response_format="legacy"` は既定で無効です。
オペレーターが `MYIRTEAM_LEGACY_RESPONSE_FORMAT=on` を設定しない限り、legacy の要求は
ツール実行前に拒否され、`LEGACY_RESPONSE_FORMAT_DISABLED` が返ります。このスイッチは、
legacy 出力が削除されるまでの間、移行が済んでいない連携のためだけに存在します。

## ソースのみのリポジトリ

公開リポジトリには MCP のソース、ワークフロー、スキーマ、ランタイムアダプター、ドキュメント、
匿名化されたテストフィクスチャが含まれます。以下は意図的に含めていません。

- 実際のエンドポイント証拠、収集済み ZIP、サイドカー、フォレンジックレポート
- マシン固有の MCP／エージェント設定
- サードパーティの実行ファイル、DLL、パーサーのマップ／プラグイン、ルールバンドル
- 別途ビルドまたは配布される現場収集ツール `9SEC_EvidW.exe`

任意のツールは [`External Tools/README.md`](External%20Tools/README.md) に従って
ローカルにインストールしてください。期待されるバージョン、固定パス、SHA-256 は
[`external_tools_manifest.json`](External%20Tools/external_tools_manifest.json) に
機械可読な形で記録されています。`python bootstrap_tools.py --install --accept-licenses` は
Hayabusa、capa、YARA-X、IR_Collect、EZ Tools（.NET 10 ランタイムが必要）、local-forensic が
使う Sysinternals ツールをダウンロードして
検証します。明示的に実行したときだけ動作し、MCP サーバーは何もダウンロードしません。ソースのみの検証はこれらのツールなしで動作し、ツールを使う
E2E テストは固定されたツールがインストールされるまで `SKIP` を報告します。

## エージェントへのクイック登録

```powershell
python -m pip install --require-hashes --only-binary=:all: -r requirements.lock.txt
```

`requirements.lock.txt` は 4 つのサーバーが必要とするすべてのパッケージ（間接依存を含む）を
レビュー済みのバージョンと SHA-256 に固定するため、異なるファイルは pip が拒否します。
4 つのサーバーはすべて MCP Python SDK v2 系（`mcp>=2.3,<3`）に固定され、MCP プロトコル
2025-11-25 と 2026-07-28 に対応します。各サーバーはツール呼び出しを一度に 1 つずつ実行します。
SDK v3 への移行には別途互換性の確認が必要です。

次に、現在のプロジェクト位置に合わせて MCP 設定を生成します。

```powershell
python portable_setup.py
```

generic、Claude、Cursor、AGY 用の JSON と Codex 用の TOML が生成されます。該当する
ファイルをインポートまたはマージし、クライアントを再読み込みしてください。プロジェクトを移動
した場合や USB のドライブレターが変わった場合は、もう一度実行します。詳細は
[`PORTABLE.md`](PORTABLE.md) を参照してください。ランタイムがワークスペースの指示を自動で
読み込まない場合は、[`BOOTSTRAP.md`](BOOTSTRAP.md) をプロジェクトまたはシステムの指示に
取り込んでください。新しい調査は必ず次の呼び出しから始まります。

```text
myirteam-core/resolve_investigation_intent("<ユーザー要求の全文>")
myirteam-core/get_workflow("<リゾルバーが返した workflow_id>")
```

Codex は [`AGENTS.md`](AGENTS.md)、AGY は [`.agents/`](.agents/) アダプター、Claude Code は
[`CLAUDE.md`](CLAUDE.md) からこのエントリポイントを読み込みます。その他のクライアントは
`BOOTSTRAP.md` を使い、MCP の検出しかできない場合は先に
`myirteam-core/get_bootstrap_instructions` を呼び出せます。どのクライアントも同じ manifest
リゾルバーと機械可読ワークフローを使います。

## 4 つの利用形態

| 形態 | 用途 | エントリポイント |
|---|---|---|
| **ライブホストの AI 調査** | MCP サーバーを実行している Windows ホストのリアルタイムトリアージ。MCP クライアントは管理者として起動してください。そうしないと Windows が証拠の一部を表示しません | `local-forensic` MCP（[`mcp-server/`](mcp-server/)）、ワークフロー ID `infection-investigation`、`event-investigation`、`file-investigation` |
| **オフライン詳細解析** | 収集済みアーティファクトのフォルダー／ZIP を安全なコピーで解析し、facts、ATT&CK Guided Hunt、ホスト間相関、調査グラフを生成。ZIP にはメンバー数・サイズ・圧縮率の制限と解析前後のソース SHA-256 があり、欠けている count map は明示的に unavailable と表示。エンジンの facts は IR_Collect と UAC の収集結果に加え、元の Windows パスを保持するパッケージ（KAPE、Velociraptor、CyLR、手動コピー）も対象です。入力ごとに Windows インストールは一つで、その後は必ず Hayabusa と `artifact-forensic` で生のアーティファクトを解析（IR_Collect エンジンがなくても利用可能） | `ir-collect` MCP（[`ir-collect-mcp/`](ir-collect-mcp/)）、ワークフロー ID `deep-analysis`（AGY エイリアス `/deep-analysis <folder>`） |
| **オフラインのアーティファクトハント** | サイドカーの検証、証拠と ZIP メンバーの棚卸し・ハッシュ化（アーティファクトのカバレッジを明示）、ZIP または単体の EVTX、Prefetch、Amcache と Registry（制限付き `.LOG1/.LOG2` を含む）、MFT／USN の解析、PE・エントロピー・文字列の確認、ソースの種類に合った Hayabusa、capa、YARA のリード生成 | `artifact-forensic` MCP（[`artifact-forensic-mcp/`](artifact-forensic-mcp/)）、ワークフロー ID `offline-artifact-investigation`、`offline-file-investigation` |
| **Model A：USB 収集 → ラボ解析** | フォレンジック用 USB を侵害された端末に持ち込み**収集のみ**を行い、解析はラボに戻ってから実施（被害端末では AI を動かさない） | [`usb-collect/`](usb-collect/) で収集 → `ir-collect` で解析 |

## Model A：端末では収集のみ、ラボで解析（推奨の現場フォレンジック手順）

被害端末では収集ツールを 1 つだけ実行し、出力は USB に書き込んで痕跡を最小限にします。解析は
すべてラボで行い、AI が被害端末に触れることはありません。

```
[現場]   管理者権限で usb-collect\COLLECT.bat を実行  ->  <HOST>-<UTC>.zip (+.sha256) を USB に保存
   |                                                     （端末の C: ではなく USB に書き込み、保管の連鎖を記録）
[ラボ]   SHA-256 を検証  ->  ir-collect: analyze_triage_zip("<...>.zip")
   |                         （または correlate_hosts / expand_investigation_graph）
[判定]   呼び出し側 AI が SOC 因果分析 + 厳格なレビュー + レポートを実施（Guided Hunt のヒットはリードであり判定ではない）
```

- 現場用クイックリファレンス：[`usb-collect/FIELD_SOP.md`](usb-collect/FIELD_SOP.md)
- ラボ解析ホストのデプロイ：[`DEPLOYMENT_CHECKLIST.md`](DEPLOYMENT_CHECKLIST.md)
- 完全なマニュアル：[`usb-collect/MANUAL.md`](usb-collect/MANUAL.md)
- 解析エンジン（MCP）の設計とツール一覧：[`ir-collect-mcp/DESIGN.md`](ir-collect-mcp/DESIGN.md)、[`ir-collect-mcp/README.md`](ir-collect-mcp/README.md)

## ir-collect MCP（AI 非依存、任意の MCP クライアントで利用可能）

IR_Collect の**オフライン解析エンジン**を独立した MCP サーバーとして提供し、どのエージェント
ランタイムからも利用できます。ツールは 7 つで、読み取り専用の解析ツールが 6 つ
（`get_ircollect_info`、`analyze_artifact_folder`、`analyze_triage_zip`、
`ingest_analysis_report`、`correlate_hosts`、`expand_investigation_graph`）、**ゲート付き**
の収集ツールが 1 つ（`collect_triage_package`、既定で無効）です。詳細は
[`ir-collect-mcp/`](ir-collect-mcp/) を参照してください。

> デプロイ時の注意：`IRCOLLECT_EVIDENCE_ROOTS` を設定するまで、解析ツールはすべてのパスを
> 安全に拒否します。使用中の MCP クライアント設定で証拠フォルダーを指定してください。汎用の例は
> [`mcp-config.example.json`](mcp-config.example.json)、AGY アダプターの設定は
> [`.agents/mcp_config.json`](.agents/mcp_config.json) にあります。

## 強制される制御と保管の連鎖

- **ツールアノテーション**：すべての MCP ツールが `readOnlyHint`／`destructiveHint` を宣言する
  ため、クライアントは呼び出し前に読み取り専用ツールとホストを変更するツールを区別できます。
- **証拠台帳（ledger）**：3 つの証拠サーバーは、すべての呼び出しを `cases/ledger/` 配下の
  追記専用・ハッシュチェーン付き JSONL に記録します。各応答の `provenance.ledger_ref` は対応する
  レコードを指し、外部アンカーとして `prev_record_hash` を含みます。`seq` と
  `prev_record_hash` をチケットや SIEM に記録しておき、
  `python -m myirteam_common.ledger verify <file> --anchor <seq>:<prev_record_hash>` で
  検証すれば、ハッシュを再計算して台帳全体を書き換えた場合でも検出できます。基本の検証：
  `python -m myirteam_common.ledger verify <file>`。
  台帳のコアは標準ライブラリのみに依存する独立パッケージ
  [`packages/mcp-evidence-ledger`](packages/mcp-evidence-ledger/README.md)
  （形式は [SPEC.md](packages/mcp-evidence-ledger/SPEC.md)）で、他の MCP サーバーでも利用できます。
- **ライブ収集の 3 つのゲート**：デプロイ時のフラグ → `acknowledge_live_response` → MCP
  elicitation による人の確認（オペレーターは応答と台帳に記録）。
- **Claude Code の調査モード**：[`.claude/settings.json`](.claude/settings.json) のフックが、
  リゾルバーの呼び出し後にシェル、ファイル書き込み、サブエージェント、証拠の直接読み取り、ライブ
  収集をブロックします（新しい HTML レポートはユーザーの承認が必要）。ユーザーは
  `#end-investigation` だけのメッセージ（前に短いラベルを付けても可）でモードを終了します。さらに
  `permissions.deny` が、台帳、フック、`.claude/settings*.json`、フックの状態ファイルに対する
  変更（Edit ルールで Write なども対象）を常に禁止します。これらの制御はエージェントのファイルツールを制約するものです。
  本番ホストではオペレーティングシステムの権限でも `cases/ledger/` と `.claude/` を保護して
  ください。
- **MCP ネイティブのエントリポイント**：各ワークフローは `myirteam-core` の MCP プロンプトです
  （Claude Code では `/mcp__myirteam-core__infection-investigation` など）。契約ドキュメントは
  `myirteam://` リソースとして提供され、`evidence_v1` の応答は `structuredContent` としても
  返されます。
- **Autoruns の要約とページング**：`collect_autoruns(view="summary")` は件数、事実に基づく
  属性フラグ、スナップショット ID を返します。`read_autoruns_snapshot` は同じスナップショットを
  ページ単位で読むため、数千行を一度に返すことはありません。
- **その他のライブ結果のページング**：大きな結果は先頭の行を返し、残りは `read_live_snapshot` で
  同じ収集結果から読みます。サーバーが管理者として実行されておらず行が欠ける可能性がある結果には、
  制限 `NOT_ELEVATED` が付きます。

詳細は [`AI_AGENT_GUIDE.md`](AI_AGENT_GUIDE.md) §5 を参照してください。

## 検証と開発

すべてのテストは [`tests/suite/test_scripts.py`](tests/suite/test_scripts.py) から実行
されます。各テストは単独でも実行できるスクリプト（`python -B <script>`）なので、pytest のない
現場の Windows ホストでも検証できます。新しいテストスクリプトはこの一覧に登録する必要があり、
登録しないとスイートが失敗します。

```powershell
python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock.txt
python -m pytest -q -rs                                  # ソース + MCP SDK の全テスト（SDK がない場合は SKIP）
python -m ruff check .                                   # lint
python -m mypy                                           # myirteam_common、portable_*.py、3 つのサーバーパッケージ
python portable_setup.py --check-reference               # コミット済みの MCP 設定とツールの固定値が一致するか
```

カバレッジ（各スクリプトはサブプロセスで `coverage run --parallel-mode` により実行されます。
設定としきい値は `pyproject.toml` の `[tool.coverage]` にあります）：

```powershell
python -m coverage erase                                 # 以前の（中断を含む）実行で残ったデータを削除
$env:MYIRTEAM_COVERAGE = "1"; python -m pytest -q -rs; Remove-Item Env:MYIRTEAM_COVERAGE
python -m coverage combine
python -m coverage report                                # fail_under を下回ると失敗
```

ツールレベルのテスト（`tests/test_local_forensic_tools.py`、
`ir-collect-mcp/tests/test_ircollect_tools.py`、
`artifact-forensic-mcp/tests/test_artifact_tools.py`）は、PowerShell、Sysinternals、
IR_Collect、Hayabusa、capa、YARA、EZ Tools の実行部分をテスト用の代替に置き換えます（範囲を
制限した実行部分そのものは、現在の Python インタープリターで実際に動かします）。パラメータ検証が
実行より先に行われること、入力が `FORENSIC_*` 環境変数だけで渡されること、Evidence Envelope の
ツール名とターゲット、ソース証拠が変更されないことを検証します。

実際の外部ツールやホストが必要な手動 E2E テストはスイートに含まれません。

```powershell
python artifact-forensic-mcp\tests\e2e_static_tools.py   # 固定版ツールをインストール済みの場合。未インストールのツールは SKIP
python ir-collect-mcp\tests\e2e_sample_case.py           # 固定版 9SEC_EvidW.exe をインストール済みの場合。未インストールなら SKIP
```

- **ツール固定値の唯一の情報源**：外部ツールのバージョンと SHA-256 は
  [`External Tools/external_tools_manifest.json`](External%20Tools/external_tools_manifest.json)
  だけで管理されます。`mcp_env_pin` が対応するサーバーの環境変数を指定します。
  `portable_setup.py` はこれをもとにマシンごとの設定を生成し、`--write-reference` は
  `mcp-config.example.json` と `.agents/mcp_config.json` を再生成します。サーバーに組み込まれた
  `BUNDLED_*` 定数は実行時のフォールバックで、`static_validate.py` が manifest と同じであることを
  強制します。
- **CI**：`source-only`（Windows、SDK なし）でコアが SDK に依存しないことを確認し、`full`
  （Windows／Ubuntu × Python 3.11／3.13）で lint、型チェック、設定のずれ、全テストを実行します。
  そのうち Ubuntu／Python 3.13 ではカバレッジのしきい値も強制します。Dependabot が pip と
  GitHub Actions を毎週チェックします。

## その他のドキュメント

- エージェント共通の AI エージェント契約：[`AI_AGENT_GUIDE.md`](AI_AGENT_GUIDE.md)
- ランタイム共通の最小起動契約：[`BOOTSTRAP.md`](BOOTSTRAP.md)
- Claude Code 起動アダプター：[`CLAUDE.md`](CLAUDE.md)
- 機械可読な機能とツール一覧：[`agent-manifest.json`](agent-manifest.json)
- 汎用 MCP 設定テンプレート：[`mcp-config.example.json`](mcp-config.example.json)
- ポータブルデプロイと USB の移設：[`PORTABLE.md`](PORTABLE.md)
- ラボ解析ホストのデプロイチェックリスト：[`DEPLOYMENT_CHECKLIST.md`](DEPLOYMENT_CHECKLIST.md)
- 証拠のプライバシー、エアギャップ運用、ローカルモデル：[`PRIVACY.md`](PRIVACY.md)
- 公開 DFIR データセットによる検証：[`VALIDATION.md`](VALIDATION.md)
- 調査レポートテンプレート：[`templates/report-template.md`](templates/report-template.md)
- 合成デモケースとクイックスタート：[`examples/demo-case/`](examples/demo-case/README.md)
- 公開 EVTX の実行記録デモ：[`examples/evtx-demo/`](examples/evtx-demo/README.md)
- 証拠／ワークフローのスキーマ：[`schemas/`](schemas/)
- 機械可読ワークフロー：[`workflows/`](workflows/)
- 外部ツールの配置規則：[`External Tools/README.md`](External%20Tools/README.md)
- 脆弱性の報告と証拠提出の方針：[`SECURITY.md`](SECURITY.md)

## コントリビュート

バグ報告、実運用での workflow へのフィードバック（証拠は含めないでください）、合成テスト
データ、翻訳、新しい artifact パーサーを歓迎します。開発環境、CI のチェック、貢献時の証拠に
関するルールは [`CONTRIBUTING.md`](CONTRIBUTING.md)（英語）を参照してください。参加者は全員
[行動規範](CODE_OF_CONDUCT.md)に従います。変更履歴は [`CHANGELOG.md`](CHANGELOG.md) にあります。
脆弱性は [`SECURITY.md`](SECURITY.md) に従って非公開で報告してください。

## ライセンス

MyIRTeam のソースコードとプロジェクトが作成したドキュメントは
[MIT License](LICENSE) で公開されています。サードパーティのツールは含まれておらず、それぞれの
ライセンスまたは EULA に従います。
