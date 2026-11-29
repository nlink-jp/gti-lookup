# ADR-0002: ツールの作法を nlink-jp/mcptool にする

| 項目 | 値 |
|-------|-----|
| Status | **Accepted**（2026-11-29） |
| Date | 2026-11-29 |
| Binds | gti-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | 組織 ADR-031（MCP のツールの作法を 1 つのモジュールに置き、サーバは写すのをやめる）。issue nlink-jp/gti-lookup#2 |

## Context

ADR-0001 で、プロトコル層を nlink-jp/mcp に移した。その上の作法は、このリポに写したままだった。
- `internal/mcp/server.go` の殻（`handle`・`callTool`・`toolText`・`toolRawText`・`toolError`）と `structuredError`
- `decodeArgs`・`argNames`・`argError`
- 起動の差し替え口（`notifyContext`）と `(*Server).Serve`
- 探り 3 種と管の上のクライアントの試験

gti-lookup は、構造化されたエラー（`{code, message}`）を持つ lookup である（mcptool の移行の方針の家系 B。参照実装は shodan-lookup の ADR-0002。形の同じ otx-lookup の ADR-0002 にならう）。

## Decision

mcptool の移行の方針（`docs/ja/migration.ja.md`、v0.1.5 まで）に従う。このリポに当てはまる項目は次のとおり。

1. **ツールの登録（方針 §2.1）**:
   - 引数を取る 10 本のツールは、それぞれの引数の構造体を `mcptool.Add` で登録する（いままでの無名の構造体に名前をつけた）。
   - `cache_status`・`get_usage` は `AddNoArgs` で登録する。いまのスキーマは空の `properties: {}` を持ち、`closeSchemas` が閉じる。そのまま残す。
   - スキーマと構造体の名前の集合は一致していた（登録が確かめる）。
   - `(*Server).Serve` は `(*Server).Build` に替わり、`*mcptool.Server` を返す（otx-lookup とそろえる）。
2. **ハンドラとエラー（方針 §2.2）**: 引数の誤りは、いまの `invalid_argument` から mcptool の 2 つのコードにそろえる（利用者の判断、2026-11-28）。

| 失敗 | いまのコード | これからのコード | details |
|---|---|---|---|
| 必須の `id`・`value`・`query` が無い・`null` | `invalid_argument` | `missing_argument`（mcptool） | `argument: <名前>` |
| エンジンが断る引数（形の誤った `id`、解けない `value`、範囲外の `limit`、知らない `collection_type`・`order_by`・`relationship`・振る舞いの `section`、負の `offset` など） | `invalid_argument` | `invalid_arguments` | `argument: <名前>` |
| 未知の名前・型の誤り | `invalid_argument` | `invalid_arguments`（mcptool） | `argument: <名前>` |
| 鍵が無い | `missing_api_key` | いまのまま | — |
| GTI の失敗 | `auth_error`・`forbidden`・`not_found`・`bad_request`・`quota_exceeded`・`upstream_error`・`network_error`・`decode_error` | いまのまま | — |
| 結果を書き出せない・内部の誤り | `invalid_argument` | `internal_error`（mcptool） | — |

   - 文言は、いまの文をそのまま使う（エンジンの検査の文も、そのまま）。必須の引数の無い呼び出しは mcptool が断るので、その文言は mcptool の `missing required argument "…"` になる。結果を書き出せないときの文言は、`encode result: …` から mcptool の `the result could not be encoded` になる。
   - エンジンは、`invalid_argument` の誤り（`engine.Error`）に、断った引数の名前（`Arg`）を持たせる。ハンドラはそれを `invalid_arguments` と `details.argument` に直すだけで、検査を写さない。エンジンのコードはいまのままなので、CLI のコードと終了コードは変わらない（読めない文書を `decode_error` にした `fix(engine)` を除く）。
   - エンジンと GTI のほかのコードは、そのまま返す。どちらでもない誤りは、mcptool の `internal_error` にする。
   - `get_usage` は、これまでどおり説明書を平文で返す（`mcptool.Text`）。
3. **起動（方針 §2.3）**: `runMCP` は `(*Server).Build` でサーバを作り、`serve.Run` で動かす。`notifyContext` は消す。信号の試験は `serve.NotifyContext` の差し替え口で行い、入出力は `serve.Options` で渡す。mcptool の既定の選択肢（`Workers` 1、`QueueDepth` 256、Warn 以上を stderr に出すログ）は、いままでの値と同じである（ADR-0001 の決定 2）。取り消しは、これまでどおり呼び出しの ctx でエンジンを止める（ADR-0001 の決定 5）。`Serve` の「入力が nil なら断る」検査は、`serve.Run` が nil を標準入力として扱うので消す（`runMCP` はいつも入力を渡す）。
4. **試験（方針 §5）**:
   - ツールの試験は `tooltest` の上に置く。手書きの行で書いた試験は、行を `tooltest` のクライアントの呼び出しに変える土台（`serveOverClient`）の上で残す。
   - `tooltest.ProbeMatrix` を 1 本と `tooltest.SchemaContract` を 1 本置く（パスを返すツールは無い）。
   - 失敗のコードごとに、引数を取る全てのツールで MCP の上の試験を置く。文言は全体で比べる。
   - 説明書の試験（`usage_test.go`）を足す。いままで無く、ツール・引数・コードと説明書の食い違いを押さえるものが無かった。
   - 移行の前後は `mcpsnap` で突き合わせる（前の記録は v0.2.0、鍵を外した環境。送る呼び出しは、どれも引数の読み取りで断られ、GTI への問い合わせは起きない）。
5. **依存**: `github.com/nlink-jp/mcptool` v0.1.5 を足す（下限は v0.1.1。ADR-031 §3）。`github.com/nlink-jp/mcp` は v0.4.0 になる（mcptool が求める）。
6. **版**: minor を上げる（v0.3.0）。

## 外から見える変化（mcptool の詳細設計 §5.1 から）

- 値の JSON が 1 行になる（字下げをやめる）。値は同じ。
- `<`・`>`・`&` が逃がされずに届く。`\u003c`・`\u003e`・`\u0026` ではなく、そのまま届く。値は同じ。具体的には次のものである。
  - 結果の値: GTI が返す報告・IOC の属性・ルールの本文・振る舞いの節などの文。
  - 誤りの文: GTI の誤りの本文、200 で JSON でない本文が返ったときの読み取りの誤りの文（HTML のページなら `invalid character '<' …`）、`network_error` の文に入る要求の URL（問い合わせは `&` を含む）、呼び出し側の `value`・`id`・`collection_type`・`order_by`・`relationship`・`relationship_other`・`section` を引用する検査の文、呼び出し側の名前を引用する mcptool の `unknown argument "…"`。
- 引数の誤りのコードが、上の表のとおりになり、`details.argument` に名前が入る。未知の名前・型の誤りの文言は `unknown argument "…"`・`argument "…" must be …` になる。
- 誤りが重なった呼び出しで、最初に返す誤りが変わりうる（未知 → 必須 → 型の順）。
- 説明書（`usage.md`）の回復の表を、上のコードで書き直す。

これらの変化は 1 つのコミットにまとめる。どれも殻を mcptool に替えたことから生じ、ほかと切り離しては得られない。

## 見つけた不具合（移行で閉じる。別のコミットで直したものは、そう書く）

- 呼び出し側の誤りでも GTI の誤りでもない失敗（結果を書き出せない、内部の誤り）が `invalid_argument` で返り、正しい引数を直せと読ませていた。`internal_error` にした（上の 2）。
- 振る舞いの要約や MITRE の木が JSON の文書として読めないとき、それは GTI の側の失敗なのに `invalid_argument` で返っていた。MCP は正しい引数を直せと読ませ、CLI は使い方の誤りの終了コード（2）で終わっていた。`decode_error` にした（`fix(engine)` のコミット）。
- 他のホストへのリダイレクトが `x-apikey` の見出しを運んでいた（net/http は、`Authorization`・`Cookie` 以外の独自の見出しをリダイレクト先へそのまま送る。試験で実測した）。他のホストへのリダイレクトでは鍵を落とし、https から http へのリダイレクトは断るようにした（`security(gti)` のコミット）。
- MCP サーバの診断（読めない標準入力、壊れた要求）が、`mcp` サブコマンドに渡した stderr ではなく、プロセスの stderr に出ていた（vpn-lookup が v0.2.0 で直したのと同じ不具合）。`Server.Log` で受け取り、サブコマンドの stderr に出すようにした（`fix(mcp)` のコミット。独立検証で見つかった）。

## Consequences

- `internal/mcp` には、ツール・スキーマと、応答の予算（description の上限、MITRE の木の縮約）だけが残る。
- 作法の不具合は mcptool の 1 回の修正で直り、下限を上げれば届く。

## Alternatives considered

| 案 | 採らない理由 |
|---|---|
| いまの殻を残し、中で mcptool を呼ぶ | 写しが残る。ADR-031 §6 の検査（`ToolServer` を mcptool の外で作らない）も通らない |
| エンジンの検査をハンドラでエンジンより先に行う | 同じ検査の写しが 2 つになり、片方だけ直すと CLI と MCP が分かれる。エンジンが引数の名前を誤りに持たせれば足りる |

## References

- 組織 ADR-031、ADR-030、ADR-021 §4
- nlink-jp/mcptool v0.1.5: `docs/ja/migration.ja.md`、`docs/ja/design.ja.md` §5.1
- ADR-0001、shodan-lookup・otx-lookup の ADR-0002
- issue nlink-jp/gti-lookup#2
