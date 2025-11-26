# QS-TLS Stage101 — Quantum-Secure Transport with Encrypted File Transfer

> Quantum-Secure Transport Protocol prototype using QKD, X25519, SPHINCS+, and AES-256-GCM  
> This repository implements **Stage101: encrypted file transfer** over the QS-TLS channel.

---

## Overview / 概要

**QS-TLS (Quantum-Secure TLS Prototype)** は、

- 量子鍵配送（QKD）で生成された共有鍵  
- X25519（楕円曲線 Diffie–Hellman）  
- SPHINCS+（耐量子署名方式）  
- AES-256-GCM（認証付き暗号）

を組み合わせて設計された、実験的な **量子セキュア・トランスポートプロトコル** です。

Stage100 では、QS-TLS 上で

- ハイブリッド鍵交換（QKD鍵 × X25519 共有秘密）  
- SPHINCS+ によるサーバー認証  
- 暗号化されたアプリケーションデータ送受信  
- KeyUpdate（鍵ローテーション） / close_notify（安全終了）

までを実装しました。

**Stage101** では、このプロトコルの上に

> 🔐 **暗号化ファイル転送（Encrypted File Transfer）**

を追加し、実際にファイルを安全に配送できるところまで拡張しています。

---

## Features (Stage101)

- ✅ QKD-derived key + X25519 ECDH からの **ハイブリッド AES-256-GCM 鍵**  
- ✅ SPHINCS+ によるサーバー認証（ポスト量子署名）  
- ✅ TLS 風レコード層（`type + length + payload`）  
- ✅ Application Data の暗号化送受信  
- ✅ KeyUpdate によるアプリケーション鍵ローテーション  
- ✅ `/sendfile` コマンドでの **暗号化ファイル送信**  
- ✅ `FILE_META` / `FILE_CHUNK` レコードによるストリーム型ファイル転送  
- ✅ 受信ファイルの SHA-256 ハッシュ出力（整合性チェック用）

※ 本プロジェクトは **研究・学習目的のプロトタイプ** です。  
  実運用や本番システムでの使用は推奨しません。

---

## Files / ファイル構成

- `final_key.bin`  
  - 事前に QKD シミュレーション（別ステージ）で生成された共有鍵（バイナリ）。  

- `crypto_utils.py`  
  - QKD鍵ロード、X25519 鍵生成、ハイブリッド鍵導出、AES-GCM 暗号化・復号などの共通暗号ユーティリティ。

- `pq_sign.py`  
  - SPHINCS+（耐量子署名）の鍵生成・署名・検証モジュール。  
  - `ensure_server_keys()` / `generate_or_load_server_keys()` 等からサーバー鍵ペアを取得します。

- `pq_server_keys.json`（自動生成）  
  - SPHINCS+ のサーバー秘密鍵／公開鍵を保存する JSON ファイル。

- `qs_tls_common.py`  
  - QS-TLS の共通処理（レコード送受信、AES-GCM でのレコード暗号化/復号、KeyUpdate など）。

- `qs_tls_server.py`  
  - QS-TLS サーバー実装。  
  - Handshake（ClientHello / ServerHello / ServerAuth / ClientKey）、  
    ハイブリッド鍵生成、暗号化アプリケーションデータ受信、  
    **暗号化ファイル受信（Stage101新機能）** を実装。

- `qs_tls_client.py`  
  - QS-TLS クライアント実装。  
  - Handshake 実行後、テキストメッセージ送信、KeyUpdate、  
    `/sendfile` による **暗号化ファイル送信** を実装。

---

## Requirements / 動作環境

- Python 3.10 以降（開発環境想定）
- `cryptography` ライブラリ
- `pysphincs` / `pqcrypto` など、`pq_sign.py` が利用する PQ 署名ライブラリ  
  （環境によって異なるため、詳細は `pq_sign.py` を参照）

インストール例（cryptography）:

```bash
pip install cryptography
How to Run / 使い方
1. 準備
このリポジトリをクローンするか、フォルダとして配置する。

事前に QKD シミュレーションで生成した final_key.bin を同じディレクトリに置く。

pq_sign.py を実行し、SPHINCS+ サーバー鍵を生成する（例）:

bash
コードをコピーする
python3 pq_sign.py
SPHINCS+ の鍵が pq_server_keys.json に保存されます。

2. サーバー起動
別ターミナルで:

bash
コードをコピーする
cd path/to/stage101
python3 qs_tls_server.py
サーバーが正常に起動すると:

text
コードをコピーする
[Server] Listening on 127.0.0.1:50100 ...
などと表示されます。

3. クライアント起動
別ターミナルで:

bash
コードをコピーする
cd path/to/stage101
python3 qs_tls_client.py
コンソールにプロンプトが表示されます:

text
コードをコピーする
送信メッセージを入力 (/keyupdate /sendfile /quit も可):
4. コマンド一覧（クライアント側）
通常メッセージ
→ 任意のテキストを入力して Enter
→ 暗号化されてサーバーへ送信され、サーバーから Echo 応答が返ってきます。

./keyupdate
→ KeyUpdate レコードを送り、クライアント・サーバー双方でアプリケーション鍵をローテーションします。

/sendfile
→ 暗号化ファイル送信を開始します。
→ その後にファイルパス入力を求められます例：

text
コードをコピーする
送信したいファイルのパスを入力してください: /Users/you/Desktop/sample.pdf
サーバー側には received_sample.pdf のようなファイルとして保存され、
SHA-256 ハッシュが表示されます。

/quit
→ 終了メッセージを暗号化送信した後、close_notify を送って安全にセッションを終了します。

Protocol Overview / プロトコル概要（簡略）
Handshake

ClientHello / ServerHello でプロトコルバージョンやグループ（x25519）を交換。

サーバーは X25519 公開鍵を SPHINCS+ 署名付きで送信（ServerAuth）。

クライアントは署名検証を行い、サーバーを認証。

クライアントが自分の X25519 公開鍵を送り、共有秘密を生成。

QKD鍵と ECDH 共有秘密からハイブリッド鍵を派生し、AES-256-GCM 鍵とする。

Record Layer

type (1byte) + length (2byte) + payload の固定ヘッダ。

APPLICATION_DATA / FILE_META / FILE_CHUNK などのレコードタイプをサポート。

File Transfer

クライアントは FILE_META にファイル名・サイズを AES-GCM で暗号化して送信。

続けて、ファイル本体をチャンクに分割し、FILE_CHUNK として暗号化送信。

サーバーは受信したチャンクを順番に書き込み、SHA-256 を計算して完了時に表示。

KeyUpdate / CloseNotify

KEY_UPDATE レコードでアプリケーション鍵をローテーション。

ALERT (close_notify) レコードでセッションを安全に終了。

Security Notes / セキュリティに関する注意
この実装は 研究・学習用のプロトタイプ です。

実運用向けに設計された完全な TLS 実装ではなく、
エラー処理・タイムアウト・再送制御・DOS耐性などは簡略化されています。

実際のシステムで利用する場合は、専門家によるレビュー・検証が必須です。

License / 著作権とライセンス
text
コードをコピーする
Copyright (c) 2025 Motohiro Suzuki
This project is released under the MIT License.
See the LICENSE file for full license text.

研究・書籍・プロダクト・教育資料などで本プロジェクトを利用する場合は、
可能であれば以下のクレジット表記を含めてください：

“QS-TLS prototype (Stage101) by Motohiro Suzuki (mokkunsuzuki-code)”

商用利用の際に個別相談が必要な場合は、
GitHub Issues などからご連絡ください。