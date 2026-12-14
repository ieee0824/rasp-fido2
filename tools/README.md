# 登録から認証までの動作確認

`check_key.py` はテスト用のRPとCTAPクライアントを兼ねる。RP IDは `example.test` に固定し、ネットワーク接続やブラウザは使わない。通常の試験では資格情報IDや秘密情報をファイルに保存しない。電源断試験の `--register-to` は公開鍵、資格情報IDを含む記述子、方式だけをMacに保存する。

## Macでシミュレーターを試す

リポジトリのルートから実行する。Python 3.15で確認した。

```sh
cargo build --locked --release -p simulator
python3 -m venv .venv
.venv/bin/python -m pip install -r tools/requirements.txt
.venv/bin/python tools/check_key.py --profile es256
.venv/bin/python tools/check_key.py --profile ml-dsa-44
```

それぞれ新しいシミュレーターを `--auto-touch` で起動し、標準入出力に64バイトのCTAPHIDレポートを流す。自動承認はシミュレーター内に限定する。この経路ではUSB機器にアクセスしない。

## QEMUでARMコードを試す

上の仮想環境と[ビルド環境](../README.md)に加え、`qemu-system-arm` を使う。`raspi0` で仮想UARTを通して64 Bずつ読み書きする。起動、タイマー割り込み、CTAPHID、ボタンの状態遷移、署名を通る。DWC2ドライバ全体とGPIO入力は試験用に置き換える。

```sh
tools/build.sh es256 qemu-test
tools/build.sh ml-dsa-44 qemu-test
.venv/bin/python tools/check_key.py --qemu --profile es256
.venv/bin/python tools/check_key.py --qemu --profile ml-dsa-44
```

タッチ判定を試す場合は、仮想GPIOの読み取り回数を入力し、起動時の校正から登録・認証までを通す。物理的な感度は実機で確認する。

```sh
for profile in es256 ml-dsa-44; do
  tools/build.sh "$profile" qemu-touch
  .venv/bin/python tools/check_key.py --qemu-touch --profile "$profile"
done
```

検証終了時にクライアントがQEMUへ終了シグナルを送る。`target/qemu` と `target/qemu-touch` の自動承認版は実機には使わない。実機用ZIPにはこのビルドを含めない。

## Zero W試作機を試す

実機を選ぶ場合だけPython用のHIDAPIを追加する。次のコマンドは `--list` が表示したパスを `--hid-path` に渡したときに限り指定の機器を開く。試験用のVID/PID `ffff:0001` とFIDO Usage Page/Usage `f1d0:0001` を照合する。OSがUsage情報を取得できない場合は一覧に出ない。

```sh
.venv/bin/python -m pip install hidapi
.venv/bin/python tools/check_key.py --list
# 次の行はUSB通信のみ。タッチは不要
.venv/bin/python tools/check_key.py --profile es256 --probe --hid-path '一覧のパス'
# 次の行は登録と認証でそれぞれ物理操作が必要
.venv/bin/python tools/check_key.py --profile es256 --hid-path '一覧のパス'
```

実機のビルドに合わせて `--profile` を選ぶ。登録と認証でLEDが点滅するたびに1回ずつボタンを押して離す。[タッチ版](../README.md)では基板の緑LEDの点滅を確認したら、約1秒待ってGPIO17に約1秒触れ、指を基板から離す。`--probe` はINIT、PING、GetInfoのみ実行する。登録成功ごとに1スロット消費する。永続版のスロットは電源を切っても空かない。クライアントから認証器を初期化する操作は行わない。

実機では登録成功後に3秒待ってから認証を始める。タッチ版の緑LEDが点灯に戻った間は指を離す。次の点滅を確認してから2回目の操作をする。操作の制限時間は要求ごとに30秒で、CTAPエラー `0x2f` は操作待ちのタイムアウトを示す。

## 電源を切ってから同じ鍵で認証する

実機では[永続版](../README.md)を起動する。まず1回だけ登録する。公開記録の出力先は既存ファイルを上書きしない。

```sh
mkdir -p target
.venv/bin/python tools/check_key.py --list
.venv/bin/python tools/check_key.py --hid-path '登録時のパス' --register-to target/registration.cbor
```

`Public credential written` の表示後にUSBを抜き、ほかの電源も切った状態で5秒以上待つ。microSDはそのまま挿しておく。再接続して点灯したら、パスを再取得して認証のみを実行する。確認用の公開記録をなくすと、このテストクライアントはその資格情報を指定できない。

```sh
.venv/bin/python tools/check_key.py --list
.venv/bin/python tools/check_key.py --hid-path '再起動後のパス' --authenticate-from target/registration.cbor
```

QEMUでも独立した2プロセスを使って同じ試験ができる。新規の4 GiBスパースイメージを作る。既存ファイルは再利用や上書きをしない。下記の仮想カードにはテスト用の鍵を含むので共有しない。

```sh
mkdir -p target
python3 tools/provision.py --qemu target/test-card.img
for profile in es256 ml-dsa-44; do
  tools/build.sh "$profile" qemu-sd
  .venv/bin/python tools/check_key.py --profile "$profile" --qemu-sd target/test-card.img --register-to "target/$profile.cbor"
  .venv/bin/python tools/check_key.py --profile "$profile" --qemu-sd target/test-card.img --authenticate-from "target/$profile.cbor"
done
```

`qemu-sd` ではUARTと模擬タッチで実際のSDドライバを通す。`target/qemu-sd/` は試験専用で、実機にコピーしない。

## シリアル番号が異なる基板での起動拒否を確認する

`qemu-bound` と `qemu-other` は異なる番号を返す試験専用イメージ。どちらもUARTと模擬タッチを使い、エミュレーターのID以外は共通。実機用USBファームは起動時のMailbox応答だけを使い、IDを取得できない場合にテスト値を使わない。

```sh
tools/build.sh es256 qemu-bound
tools/build.sh es256 qemu-other
python3 tools/provision.py --qemu --arm-binding target/test-bound.img
.venv/bin/python tools/check_key.py --qemu-bound target/test-bound.img --register-to target/test-bound.cbor
# 別の番号では失敗し、Board binding fault が表示される
.venv/bin/python tools/check_key.py --qemu-other target/test-bound.img --probe
# 元の番号では登録済みの鍵で認証できる
.venv/bin/python tools/check_key.py --qemu-bound target/test-bound.img --authenticate-from target/test-bound.cbor
```

既存の実機SD版からの移行後は `--register-to` を再実行せず、移行前の公開記録を使って `--authenticate-from` で確認する。未移行の保存ファイルやカードのコピーは従来の鍵をそのまま利用できるため、試験用の仮想ディスクには使わない。

## OTP移行試験

[ビルドと仮想カード試験](../docs/otp.md#仮想カードだけで再試験する)を参照。`tools/test_otp.py` は実機のOTPやmicroSDを使わず、仮想カードを新規作成する。

## 成功条件

1. INITのnonceが一致し、分割したPINGがそのまま返る。GetInfoが指定した方式を広告する。
2. もう一方の署名方式だけを提示すると、登録を拒否する。
3. 登録応答のRP IDハッシュ、UP・AT、AAGUID、COSE鍵、packed自己署名が正しい。
4. 別のRPでは同じ資格情報IDが使えない。正しいRPでの認証応答はUPが立ち、登録済み公開鍵で検証できる。
5. challengeを差し替えると署名検証に失敗する。

署名はRust側とは独立したPythonの `cryptography` で検証する。失敗時は終了コードが0以外になる。USB列挙・物理ボタン・ブラウザの動作確認には、それぞれ実機または別の試験が必要。
