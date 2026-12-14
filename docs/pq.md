# 耐量子署名の設計と要素検証

## 採用範囲

登録鍵ごとに署名方式を固定する。通常版はES256、実験版はML-DSA-44のみを許可する別ビルドから始める。実験版は[NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)の3方式のうち、公開鍵と署名が最小の方式を採用した。COSEでの鍵表現と識別子は[RFC 9964 §§3–5, 8](https://www.rfc-editor.org/rfc/rfc9964.html)に従う。

| 項目 | ML-DSA-44の指定 |
|---|---|
| 登録要求 | `pubKeyCredParams = [{type: "public-key", alg: -48}]` |
| COSE公開鍵 | `{1: 7, 3: -48, -1: bstr(1312)}`。AKP型。秘密情報のラベル `-2` は送らない |
| 秘密情報 | 資格情報ごとに独立した32 Bのseed。展開秘密鍵は2,560 B。seedも秘密鍵と同じ保護が必要 |
| 署名 | Pure ML-DSA、空のコンテキスト。入力は `authenticatorData || SHA256(clientDataJSON)`。出力は2,420 Bの生バイト列 |
| 登録証明 | `packed` 自己署名。署名方式は資格情報の鍵と一致させ、証明書チェーンを付けない |

Piが受け取るのはRP IDとclientDataHashなどで、ブラウザのoriginやchallengeを独力で確かめることはできない。[WebAuthnでの検証](https://www.w3.org/TR/webauthn-3/#sctn-rp-operations)はサーバー側に残る。

### 降格を許さない試験

1. サーバーは登録と認証のそれぞれで新しい使い捨てchallengeを発行し、アカウント、セッション、目的、期限と結び付ける。登録時は `-48` だけを提示。実験用クライアントはローカルの試験RPに限定し、USB HID経由でCTAPに変換する。
2. サーバーはtype、origin、challenge、rpIdHash、UPと要求したフラグを検査。登録時はCOSEの型・アルゴリズム・鍵長、自己署名も確認する。資格情報IDと公開鍵、RP、アカウント、アルゴリズムを一緒に保存する。
3. 認証時は登録済みの鍵と方式を参照し、新しい署名を検証する。未知のID、改変、再送、ES256への置換は拒否する。再登録やアカウント回復に従来鍵だけで通れる経路があれば、アカウント全体の耐量子性は主張できない。
4. 一般ブラウザでの試験はOS・ブラウザ・RPの組合せごとに行う。非対応なら明示的に失敗させる。COSEの登録だけでは、各製品がこの方式を運べるとは限らない。[WebAuthn向けML-DSAの提案](https://datatracker.ietf.org/doc/html/draft-vitap-ml-dsa-webauthn-05)は個人提出のInternet-Draft。

ES256との併用は別資格情報であり、両署名の検証を必須にするハイブリッド方式は今回の範囲外。既存のES256鍵は再登録が必要。将来の[CTAP PIN/UVプロトコル](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html)のP-256鍵交換、サーバーとの通信、起動経路、RAM内の秘密情報は、この署名方式だけでは保護できない。

## 転送量

[ホスト試験](../experiments/pq-wire/tests/wire.rs)でCBORを生成して測定した。資格情報IDは32 B、拡張なし、登録は自己署名、認証は資格情報記述子を含みユーザー情報なし。各応答は先頭のCTAP成功ステータス1 Bを含む。

| 応答 | 実測バイト数 | 計算上の64 Bレポート数 | 4,096 Bの残り |
|---|---:|---:|---:|
| MakeCredential | 3,858 | 66 | 238 B |
| GetAssertion | 2,521 | 43 | 1,575 B |

[CTAPHID](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html)のペイロード上限は `57 + 128 × 59 = 7,609 B`。これは試作機が受け付ける4,096 Bとは別の上限。登録時の余裕は小さいため、拡張や証明書を追加する際は最長応答を再計算する。パケット数はUSBでの実測時間を表さない。

## 実装後の検証

[共通の署名実装](../core/src/crypto.rs)ではML-DSA-44の署名に追加乱数を使う。ES256も追加乱数を利用する。署名中に乱数が取得できない場合は失敗させる。MacとQEMUで、[Pythonの検証クライアント](../tools/README.md)による独立した署名検証に成功した。実機用と試験用の違いは[README](../README.md)に記載した。

## 初期の要素検証を再現する

Macでの確認環境はRust 1.100.0、クロスビルドはnightly-2026-02-12とrust-src。nightlyが未導入の場合は `rustup toolchain install nightly-2026-02-12 --profile minimal --component rust-src` で用意する。

```sh
cd experiments/pq-wire
cargo test --locked --release -- --nocapture
cargo +nightly-2026-02-12 build --locked -Zbuild-std=core --target armv6-none-eabi --release --lib
```

- **Macで確認済み** — 既知の全ゼロseedから生成した公開鍵のSHA-256がPython cryptography 50.0.2の出力と一致。Rust側で登録・認証の署名を作り、同じRustライブラリで検証した。rpIdHash、UP、clientDataHashを個別に変更した場合は検証に失敗した。固定seedや固定challengeは試験専用。
- **ビルド確認済み** — [署名ライブラリ](../experiments/pq-wire/src/lib.rs)は `no_std` で、OS乱数・ヒープを使わずARM向けにコンパイルできた。CBOR生成とSHA-256による試験データ作成はホスト側のテストに含めた。生成物は `libpq_wire.rlib` であり、起動イメージではない。
- **要素検証の範囲外** — 実機起動、USB列挙、性能、消費電流、サイドチャネル耐性、ブラウザ互換性。初期の単独試験は決定論的署名を使用した。[使用したml-dsa 0.1.3](https://docs.rs/ml-dsa/0.1.3/ml_dsa/)は独立監査を受けていないと明記している。
