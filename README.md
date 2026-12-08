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

## 対応機種

もともとのアプリ「エリアフリーTV Plus」(areafree_tvplus 1.0.11.13) が
対象としていた機種。tunerctl はサービス一覧で判定するので、下表の機種で
なくても X_AirTunerControl を持つ機器なら動く可能性がある。

| 機種 | ブランド | 備考 | 根拠 |
|---|---|---|---|
| PIX-BR310L | ピクセラ | | APK 内の機種名テーブル |
| PIX-BR310W | ピクセラ | APK 内にファームウェア配布 URL (pix_br310w) あり | 実機確認済み (FW 1.0.1 r2) |
| PIX-BR320 | ピクセラ | Windows 8 向け、2012-10 発売 | APK 内＋Web |
| PIX-BR321 | ピクセラ | Android 向け、2012-12 発売 | APK 内＋Web |
| PIX-BR310L-DV | ピクセラ | ネイティブライブラリにのみ登場 | ネイティブ lib のみ |
| PIX-DT274-FW0 | 富士通 | = FMV-NTV1（ネットワークテレビチューナー）。地上/BS/CS 3波 | 実機確認済み (FW 1.0.11 r7) |
| POE-BR100-YB1 | OEM | 製品型番は BMMPX1301 | APK 内の機種名テーブル＋ユーザー確認 (2026-12-04) |
| POE-BR310L-SB1 | SoftBank SELECTION | = SB-TV06-WRIP。正式名称「SoftBank SELECTION エリアフリー録画対応デジタルTVチューナー Plus」 | 実機確認済み (FW 1.0.2 r1) |
| POE-BR310L-SB2 | SoftBank SELECTION | | APK 内の機種名テーブル |

実機で確認済みなのは POE-BR310L-SB1、PIX-BR310W、PIX-DT274-FW0。
その他は APK の解析結果で、
サービス構成が同じなら tunerctl でも動くはずだが未検証。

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

## EPG 調査ツール（epg_probe.py / epg_decode.py）

チューナーの `/epg/<wave>/0x<networkID>` が返す番組表データの調査用。

- `epg_probe.py` — ContentDirectory のツリー表示と EPG 本体の取得。
- `epg_decode.py` — 取得した EPG 本体（XOR チェーンで難読化された
  独自形式）をデコードして番組表として表示する。タイトルと説明文の
  分離、ARIB STD-B24 方言（行切替・英数字ラン・括弧グループ）の
  デコードに対応。形式の詳細はファイル冒頭の docstring に記載。
  実機の DIDL とバイト単位で一致することを確認済み。

## 既知の制限

- ライブ視聴は未対応。配信 URL は DTCP-IP 保護（ペアリング＋DRM）が
  必要で、この CLI の範囲外。
- SSDP が 0件でも直接 `--target` 指定なら動く（Windows の multicast /
  ファイアウォールで SSDP が届かない環境があるため）。
- `signal` の周波数は ISDB-T 物理チャンネルからの計算値
  （ARIB STD-B31、APK 内の周波数表と一致）。チューナーへの指定は Hz。
