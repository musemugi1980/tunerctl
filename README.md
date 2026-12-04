# tunerctl — DLNA/UPnP TVチューナー用 CLI

LAN 内のテレビチューナーを探して操作する、Python 3 標準ライブラリだけの
CLI ツール。特定の機種・IP に特化していない。

## 仕組み

起動時にチューナーを探す（SSDP M-SEARCH）。見つかった機器の
`description.xml` を読んで機種を識別し、その機器が実際に提供している
サービスだけを有効化する。

- どの DLNA MediaServer でも：状態の基本表示、チャンネル一覧
- Pixela AirTuner サービス
  (`urn:schemas-pixela.jp:service:X_AirTunerControl:1`) がある機器：
  チューナー状態、チャンネルスキャン（地域コード指定）、選局＋受信レベル、
  トランスコード設定、EPG スキャン、最終チャンネル
- Pixela 録画予約サービスがある機器：録画予約一覧、録画状態

確認済みの実機：SB-TV06-WRIP（POE-BR310L-SB1、FW 1.0.2 r1）。
APK 内の機種名からは PIX-BR310L / 310W / 320 / 321、
POE-BR100-YB1 / POE-BR310L-SB1 / SB2 も同じ系列とみられる
（未検証。サービス一覧が同じなら動くはず）。

## 使い方

```
# 機器を探す（SSDP がブロックされている環境では --subnet を使う）
python3 tunerctl.py discover
python3 tunerctl.py discover --subnet 192.168.0.0/24

# 対象を指定しないと自動探索する（1台だけ見つかればそれを使う）
python3 tunerctl.py status
python3 tunerctl.py channels --wave tb
python3 tunerctl.py channels --wave all --count 30

# 対象を明示する（IP / IP:ポート / description.xml の URL）
python3 tunerctl.py --target 192.168.0.57 status

# 地域一覧（千葉 = 27）
python3 tunerctl.py area-list

# チャンネルスキャン（既存リストを破棄するので --confirm が必須）
python3 tunerctl.py scan --wave tb --area 27 --confirm --watch

# 受信レベル（MX 16ch / チバテレビ 30ch など）
python3 tunerctl.py signal --wave tb --ch 16
python3 tunerctl.py signal --wave tb --freq-mhz 557.142857

# その他
python3 tunerctl.py watch
python3 tunerctl.py transcode
python3 tunerctl.py last-channel --wave bs
python3 tunerctl.py schedules
python3 tunerctl.py record-state
python3 tunerctl.py epg-scan --wave tb --confirm
```

共通オプションはサブコマンドの前後どちらでも書ける。
`--json` を付けると JSON で出力する。

## 安全装置

- `scan` は有効な AreaCode（10〜62）では `--confirm` がないと拒否する。
  無効なコード（例 999）はチューナー側が 402 Invalid Args で弾くことも
  実機で確認済み。
- `epg-scan` も `--confirm` が必要（地デジで約15分かかる）。
- 読み取り系（status / channels / signal の参照部分）はペアリング不要で
  動くことを実機で確認済み。書き込み系は上記の通り確認つきで実行する。

## 既知の制限

- ライブ視聴は未対応。配信 URL は DTCP-IP 保護（ペアリング＋DRM）が
  必要で、この CLI の範囲外。
- SSDP が 0件でも直接 `--target` 指定なら動く（Windows の multicast /
  ファイアウォールで SSDP が届かない環境があるため）。
- `signal` の周波数は ISDB-T 物理チャンネルからの計算値
  （ARIB STD-B31、APK 内の周波数表と一致）。チューナーへの指定は Hz。
