# 中継プロキシ / REPORTDATA 改ざんの攻撃テスト

`relay_proxy.py` は RP からの TLS 1.3 を自分の自己署名証明書で終端し、attester へ別の TLS 1.3 接続を張って
平文を中継する攻撃用プロキシ。RP は証明書をチェーン検証しないので TLS 自体は成立するが、
RP 側と attester 側は別の TLS セッションなので cb が異なり、RP の `decide()` で検出できるはず、というのを確かめる。

| モード | プロキシがすること |
|---|---|
| `passthrough` | 中身を変えずに中継 |
| `tamper` | `/attest` レスポンスの quote の REPORTDATA (offset 568..632) を別の値 (全ビット反転) に書き換え |
| `forge` | REPORTDATA を `SHA512(cb_rp ‖ SHA256(SPKI_proxy))` に書き換え (攻撃者が正しい値を作れる場合) |

## 自動テスト (macOS / ダミー)

```sh
attester/.venv/bin/python -m unittest discover -s tests -v
```

attester (`asgi_server.ConnectionHandler` + `api.app`、ダミー quote/ログ) とプロキシを空いているポートで
テストのプロセス内に起動し、`rp_client.run_session()` で接続する。h11 / pyOpenSSL / FastAPI が無い Python では
このテストはスキップされる。

| シナリオ | 期待する結果 |
|---|---|
| A. 直接接続 | `decide()` True、`/add` 成功 (300) |
| B. passthrough | appraisal は許可、`decide()` False (REPORTDATA 不一致)、プロキシに `/add` が届かない |
| C. tamper | `decide()` False、プロキシに `/add` が届かない |
| D. forge | **DummyVerifier では `decide()` True になり、`/add` が攻撃者に届く (既知の制約)** |

D について: forge で quote の署名は壊れるが、ダミー quote には署名が無く DummyVerifier は署名を検証しない。
これを防げるのは本物の quote に対する QVL の署名検証だけなので、実機で下記の手順で確認する。

## 実機での確認手順 (ステップ5)

### 構成

```
RP (Linux, QVL) ──ssh -L──▶ TDX VM: relay_proxy :9443 ──TLS──▶ attester (api.py) 127.0.0.1:8000
                └─ssh -L──▶ TDX VM: attester 127.0.0.1:8000   (A: 直接接続)
```

`api.py` は `127.0.0.1:8000` で待ち受けるので、RP からは SSH のポート転送で届ける。SSH 転送は TCP を運ぶだけで
TLS は RP と attester (またはプロキシ) の間で終端されるため、cb の結びつきは変わらない。

### 準備

TDX VM (attester 側):

```sh
cd attester
make build_so                         # libtdxwrapper.so
python3 api.py                        # /dev/tdx_guest があれば quote source = TdxQuoteSource
```

起動ログに `quote source: TdxQuoteSource` と `log source: LinuxLogSource` が出ていることを確認する。
別の端末で、tests/attack を VM にコピーしてプロキシを起動する (モードはシナリオごとに変える):

```sh
python3 tests/attack/relay_proxy.py --listen 127.0.0.1:9443 --upstream 127.0.0.1:8000 --mode forge
```

RP (Linux) 側:

```sh
cd relying-party
make build                            # libqvlwrapper.so。collateral を取得できる (PCCS など) 環境であること
ssh -N -L 8000:127.0.0.1:8000 -L 9443:127.0.0.1:9443 <vm>
```

`reference.toml` は `reference_template.toml` から作る。計測値は分かっていれば入れ、無ければ `"none"` にする
(このテストの論点は署名と結びつきなので)。`[policy]` は実機の TCB status が許可される設定にしておく
(A が通らないと他の結果を解釈できない)。`RP_VERIFIER` は未指定 (Linux なので qvl) か `qvl`。

### 実行と期待する結果

`settings.toml` の `attester_url` を切り替えて `python3 rp_client.py` を実行する。

| シナリオ | attester_url | プロキシのモード | 期待する結果 |
|---|---|---|---|
| A | `https://127.0.0.1:8000/` | (使わない) | TCB status が許可され `decide: True`、`/add` 成功 |
| B | `https://127.0.0.1:9443/` | passthrough | appraisal は許可、`decide: False` (REPORTDATA 不一致)。プロキシのログに `/add` が出ない |
| C | `https://127.0.0.1:9443/` | tamper | QVL の署名検証で拒否 (`allowed -> False`)。`/add` は出ない |
| D | `https://127.0.0.1:9443/` | forge | **QVL の署名検証で拒否** (`allowed -> False`)。`/add` は出ない |

C と D は、改ざんされた report body に対して QVL が `quote_verification_result = INVALID_SIGNATURE` を返すか、
`dcap_ret` が 0 以外 (検証自体がエラー) になるはず。`appraise_evidence()` はどちらでも拒否する。
どちらになったかを記録しておく (`REJECT:` の行に `wrapper_ret` / `dcap_ret` か TCB status が出る)。

記録するもの:
- rp_client の出力 (`TCB status`、`REJECT:` の行、`decide:` の行、`Secure Add Result` の有無)
- プロキシのログ (`cb_rp` / `cb_attester`、`REPORTDATA ... -> ...`、`requests from RP: [...]`)
- attester のログ (`conn=N request #k`)。B〜D で attester 側に `/add` が来ていないこと

D が QVL で拒否されれば、ダミーでの既知の制約 (自動テスト D) は実機では塞がれていることになる。
もし D が通ってしまった場合は、QVL が report body の改ざんを検出していないことになるので、
`wrapper_ret` / `dcap_ret` / `quote_verification_result` と quote を保存して調査する。
