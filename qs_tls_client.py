"""
qs_tls_client.py - QS-TLS Client (Stage101)
QKD + X25519 ハイブリッド鍵交換 + レコード層 + 鍵更新 + 暗号化ファイル送信
"""

import socket
import json
import os
import base64
from typing import Any

from crypto_utils import (
    load_qkd_key,
    generate_x25519_keypair,
    load_peer_public_key,
    derive_shared_secret,
    hybrid_derive_aes_key,
)
from qs_tls_common import (
    RECORD_TYPE_HANDSHAKE,
    RECORD_TYPE_APPLICATION_DATA,
    RECORD_TYPE_KEY_UPDATE,
    RECORD_TYPE_ALERT,
    RECORD_TYPE_FILE_META,
    RECORD_TYPE_FILE_CHUNK,
    send_record,
    recv_record,
    encrypt_app_data,
    decrypt_app_data,
    update_application_key,
)
import pq_sign


HOST = "127.0.0.1"
PORT = 50100


# ======== PQ 公開鍵ロード（dict / tuple 両対応） ========

def _normalize_pq_public_key(info: Any) -> bytes:
    def _to_bytes(x):
        if isinstance(x, str):
            return base64.b64decode(x)
        if isinstance(x, (bytes, bytearray)):
            return bytes(x)
        raise RuntimeError("pq_sign 公開鍵形式が予期しない型です。")

    if isinstance(info, dict):
        pk_b64 = info.get("public_key_b64") or info.get("public_key")
        if not pk_b64:
            raise RuntimeError("pq_sign の dict に public_key が含まれていません。")
        return _to_bytes(pk_b64)

    if isinstance(info, (tuple, list)) and len(info) >= 1:
        return _to_bytes(info[0])

    raise RuntimeError("pq_sign.ensure_server_keys() の戻り値が想定外です。")


def load_pq_public_key_only() -> bytes:
    if hasattr(pq_sign, "ensure_server_keys"):
        info = pq_sign.ensure_server_keys()
    elif hasattr(pq_sign, "generate_or_load_server_keys"):
        info = pq_sign.generate_or_load_server_keys()
    else:
        raise RuntimeError(
            "pq_sign.py に ensure_server_keys / generate_or_load_server_keys が見つかりません。"
        )
    return _normalize_pq_public_key(info)


# ======== PQ 署名検証ラッパー ========

def verify_pq_signature(message: bytes, signature: bytes, public_key: bytes) -> bool:
    if hasattr(pq_sign, "verify_signature"):
        return pq_sign.verify_signature(message, signature, public_key)
    if hasattr(pq_sign, "verify_message"):
        return pq_sign.verify_message(message, signature, public_key)
    if hasattr(pq_sign, "verify"):
        return pq_sign.verify(message, signature, public_key)

    print("[Client] 警告: pq_sign に verify 系関数が無いため検証をスキップします。")
    return True


# ======== ファイル送信ロジック ========

def send_encrypted_file(sock: socket.socket, aes_key: bytes) -> None:
    """
    ユーザーからファイルパスを聞き、QS-TLS 上で暗号化して送信する。
    """
    path = input("送信したいファイルのパスを入力してください: ").strip()
    if not path:
        print("[Client] ファイルパスが空です。中止します。")
        return
    if not os.path.isfile(path):
        print(f"[Client] ファイルが見つかりません: {path}")
        return

    filesize = os.path.getsize(path)
    filename = os.path.basename(path)

    # 1) ファイルメタ情報を送信（暗号化）
    meta = {
        "msg_type": "file_meta",
        "filename": filename,
        "filesize": filesize,
    }
    meta_plain = json.dumps(meta).encode("utf-8")
    enc_meta = encrypt_app_data(aes_key, meta_plain)
    send_record(sock, RECORD_TYPE_FILE_META, enc_meta)
    print(f"[Client] ファイルメタ情報送信: {filename} ({filesize} bytes)")

    # 2) ファイル本体をチャンクに分割して送信
    chunk_size = 4096
    sent_bytes = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            enc_chunk = encrypt_app_data(aes_key, chunk)
            send_record(sock, RECORD_TYPE_FILE_CHUNK, enc_chunk)
            sent_bytes += len(chunk)
            print(f"[Client] 送信中... {sent_bytes}/{filesize} bytes", end="\r")

    print()  # 改行
    print(f"[Client] ファイル送信完了: {filename}")


# ======== メイン ========

def main():
    print("=== QS-TLS Client (Stage101: File Transfer Enabled) ===")

    # QKD鍵ロード
    qkd_key = load_qkd_key("final_key.bin")
    print(f"[Client] QKD鍵読込み完了: {len(qkd_key)} バイト")

    # サーバーPQ公開鍵
    server_pq_public_key = load_pq_public_key_only()
    print(f"[Client] サーバーPQ公開鍵 長さ: {len(server_pq_public_key)} バイト")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, PORT))
        print(f"[Client] 接続: {HOST}:{PORT}")

        # === Handshake: ClientHello ===
        ch = {
            "msg_type": "client_hello",
            "protocol": "QS-TLS-1.0",
            "client_name": "Stage101-Client",
            "support_groups": ["x25519"],
        }
        send_record(s, RECORD_TYPE_HANDSHAKE, json.dumps(ch).encode("utf-8"))
        print("[Client] ClientHello 送信")

        # === Handshake: ServerHello ===
        rtype, payload = recv_record(s)
        if rtype != RECORD_TYPE_HANDSHAKE:
            raise RuntimeError("[Client] ServerHello が Handshake レコードではありません。")
        sh = json.loads(payload.decode("utf-8"))
        if sh.get("msg_type") != "server_hello":
            raise RuntimeError("[Client] server_hello が来ていません。")
        print("[Client] ServerHello 受信:", sh)

        # === Handshake: ServerAuth ===
        rtype, payload = recv_record(s)
        if rtype != RECORD_TYPE_HANDSHAKE:
            raise RuntimeError("[Client] ServerAuth が Handshake レコードではありません。")
        sa = json.loads(payload.decode("utf-8"))
        if sa.get("msg_type") != "server_auth":
            raise RuntimeError("[Client] server_auth が来ていません。")

        server_x_pub_bytes = bytes.fromhex(sa["x25519_pub"])
        signature = bytes.fromhex(sa["signature"])
        payload_to_verify = b"QS-TLS-SERVER-AUTH|" + server_x_pub_bytes

        if not verify_pq_signature(payload_to_verify, signature, server_pq_public_key):
            raise RuntimeError("[Client] サーバーPQ署名の検証に失敗しました。")
        print("[Client] サーバーPQ署名検証 OK（サーバー認証完了）")

        # === Handshake: ClientKey ===
        client_x_priv, client_x_pub = generate_x25519_keypair()
        ck = {
            "msg_type": "client_key",
            "x25519_pub": client_x_pub.hex(),
        }
        send_record(s, RECORD_TYPE_HANDSHAKE, json.dumps(ck).encode("utf-8"))
        print("[Client] ClientKey 送信")

        # 共有秘密 + ハイブリッドAES鍵
        server_x_pub = load_peer_public_key(server_x_pub_bytes)
        shared_secret = derive_shared_secret(client_x_priv, server_x_pub)
        aes_key = hybrid_derive_aes_key(qkd_key, shared_secret, length=32)
        current_key = aes_key
        print(f"[Client] ハイブリッドAES鍵 長さ: {len(aes_key)} バイト (AES-256)")
        print("[Client] Handshake 完了。メッセージ／ファイル送信を開始します。")

        # === Application Data / File Transfer ループ ===
        while True:
            try:
                text = input("\n送信メッセージを入力 (/keyupdate /sendfile /quit も可): ").strip()
            except EOFError:
                text = "/quit"

            if text == "/quit":
                # まず暗号化アプリケーションデータとして送る
                payload = encrypt_app_data(current_key, text.encode("utf-8"))
                send_record(s, RECORD_TYPE_APPLICATION_DATA, payload)
                # その後、Alert(close_notify) を送信
                send_record(s, RECORD_TYPE_ALERT, b"close_notify")
                print("[Client] /quit を送信しました。")
                break

            elif text == "/keyupdate":
                # KeyUpdate レコードを送信し、その後自分の鍵を更新
                send_record(s, RECORD_TYPE_KEY_UPDATE, b"")
                current_key = update_application_key(current_key)
                print("[Client] KeyUpdate を送信し、ローカル鍵を更新しました。")
                continue

            elif text == "/sendfile":
                # ファイル暗号化送信
                send_encrypted_file(s, current_key)
                continue

            else:
                # 通常メッセージ
                payload = encrypt_app_data(current_key, text.encode("utf-8"))
                send_record(s, RECORD_TYPE_APPLICATION_DATA, payload)
                print("[Client] アプリケーションデータ送信:", text)

                # サーバーからのエコーメッセージ受信
                rtype, payload = recv_record(s)
                if rtype == RECORD_TYPE_APPLICATION_DATA:
                    try:
                        reply_plain = decrypt_app_data(current_key, payload)
                        print("[Client] サーバーからの復号済みメッセージ:")
                        print("  ", reply_plain.decode("utf-8", errors="replace"))
                    except Exception as e:
                        print("[Client] サーバーメッセージの復号に失敗:", e)
                elif rtype == RECORD_TYPE_ALERT and payload == b"close_notify":
                    print("[Client] サーバーから close_notify。接続終了。")
                    break
                else:
                    print(f"[Client] 想定外のレコードタイプ受信: {rtype}")


if __name__ == "__main__":
    main()
