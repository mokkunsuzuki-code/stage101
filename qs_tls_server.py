"""
qs_tls_server.py - QS-TLS Server (Stage101)
QKD + X25519 ハイブリッド鍵交換 + レコード層 + 鍵更新 + 暗号化ファイル受信
"""

import socket
import json
import base64
import hashlib
from typing import Any, Tuple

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
PORT = 50100  # Stage100 / 101 共通ポート


# ======== PQ鍵ロード（dict / tuple 両対応） ========

def _normalize_pq_keys(info: Any) -> Tuple[bytes, bytes]:
    """
    pq_sign の戻り値を (public_key_bytes, secret_key_bytes) に正規化
    """
    def _to_bytes(x):
        if isinstance(x, str):
            return base64.b64decode(x)
        if isinstance(x, (bytes, bytearray)):
            return bytes(x)
        raise RuntimeError("pq_sign の鍵形式が予期しない型です。")

    if isinstance(info, dict):
        pk_b64 = info.get("public_key_b64") or info.get("public_key")
        sk_b64 = (
            info.get("private_key_b64")
            or info.get("private_key")
            or info.get("secret_key")
        )
        if not pk_b64 or not sk_b64:
            raise RuntimeError("pq_sign の dict に public_key / private_key が含まれていません。")

        pk = _to_bytes(pk_b64)
        sk = _to_bytes(sk_b64)
        return pk, sk

    if isinstance(info, (tuple, list)) and len(info) >= 2:
        pk = _to_bytes(info[0])
        sk = _to_bytes(info[1])
        return pk, sk

    raise RuntimeError("pq_sign.ensure_server_keys() の戻り値形式が想定外です。")


def load_or_create_pq_keys() -> Tuple[bytes, bytes]:
    if hasattr(pq_sign, "ensure_server_keys"):
        info = pq_sign.ensure_server_keys()
    elif hasattr(pq_sign, "generate_or_load_server_keys"):
        info = pq_sign.generate_or_load_server_keys()
    else:
        raise RuntimeError(
            "pq_sign.py に ensure_server_keys / generate_or_load_server_keys が見つかりません。"
        )
    return _normalize_pq_keys(info)


# ======== メイン ========

def main():
    print("=== QS-TLS Server (Stage101: File Transfer Enabled) ===")

    # QKD鍵ロード
    qkd_key = load_qkd_key("final_key.bin")
    print(f"[Server] QKD鍵読込み完了: {len(qkd_key)} バイト")

    # PQ署名鍵ロード
    pq_public_key, pq_secret_key = load_or_create_pq_keys()
    print(f"[Server] PQ公開鍵長: {len(pq_public_key)} バイト")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT))
        s.listen(1)
        print(f"[Server] Listening on {HOST}:{PORT} ...")

        conn, addr = s.accept()
        with conn:
            print(f"[Server] クライアント接続: {addr}")

            # === Handshake: ClientHello ===
            rtype, payload = recv_record(conn)
            if rtype != RECORD_TYPE_HANDSHAKE:
                raise RuntimeError("[Server] 最初のメッセージが Handshake ではありません。")

            ch = json.loads(payload.decode("utf-8"))
            if ch.get("msg_type") != "client_hello":
                raise RuntimeError("[Server] client_hello が来ていません。")
            print("[Server] ClientHello 受信:", ch)

            # X25519 鍵ペア生成
            server_x_priv, server_x_pub = generate_x25519_keypair()

            # === Handshake: ServerHello ===
            sh = {
                "msg_type": "server_hello",
                "protocol": "QS-TLS-1.0",
                "group": "x25519",
            }
            send_record(conn, RECORD_TYPE_HANDSHAKE, json.dumps(sh).encode("utf-8"))
            print("[Server] ServerHello 送信")

            # === Handshake: ServerAuth (X25519 + PQ署名) ===
            payload_to_sign = b"QS-TLS-SERVER-AUTH|" + server_x_pub
            if not hasattr(pq_sign, "sign_message"):
                raise RuntimeError("pq_sign.py に sign_message() がありません。")

            signature = pq_sign.sign_message(payload_to_sign, pq_secret_key)

            sa = {
                "msg_type": "server_auth",
                "x25519_pub": server_x_pub.hex(),  # 16進文字列で送る
                "signature": signature.hex(),
            }
            send_record(conn, RECORD_TYPE_HANDSHAKE, json.dumps(sa).encode("utf-8"))
            print("[Server] ServerAuth 送信")

            # === Handshake: ClientKey ===
            rtype, payload = recv_record(conn)
            if rtype != RECORD_TYPE_HANDSHAKE:
                raise RuntimeError("[Server] ClientKey が Handshake レコードではありません。")
            ck = json.loads(payload.decode("utf-8"))
            if ck.get("msg_type") != "client_key":
                raise RuntimeError("[Server] client_key が来ていません。")

            client_x_pub_bytes = bytes.fromhex(ck["x25519_pub"])
            client_x_pub = load_peer_public_key(client_x_pub_bytes)
            print("[Server] ClientKey 受信")

            # 共有秘密 + ハイブリッドAES鍵
            shared_secret = derive_shared_secret(server_x_priv, client_x_pub)
            aes_key = hybrid_derive_aes_key(qkd_key, shared_secret, length=32)
            print(f"[Server] ハイブリッドAES鍵 長さ: {len(aes_key)} バイト (AES-256)")
            print("[Server] Handshake 完了。アプリケーションデータ／ファイル受信を開始します。")

            current_key = aes_key

            # ファイル受信状態
            file_out = None
            remaining_bytes = 0
            file_hash = None
            file_path = None

            # === Application Data / File Transfer ループ ===
            while True:
                rtype, payload = recv_record(conn)

                if rtype == RECORD_TYPE_APPLICATION_DATA:
                    # 暗号化テキストの復号
                    try:
                        plaintext = decrypt_app_data(current_key, payload)
                    except Exception as e:
                        print("[Server] テキスト復号に失敗:", e)
                        continue

                    text = plaintext.decode("utf-8", errors="replace")
                    print("[Server] 受信メッセージ:", text)

                    if text == "/quit":
                        print("[Server] クライアントからの終了要求。接続を閉じます。")
                        break

                    # エコー返信
                    reply = f"[Server echo] {text}"
                    enc_payload = encrypt_app_data(current_key, reply.encode("utf-8"))
                    send_record(conn, RECORD_TYPE_APPLICATION_DATA, enc_payload)
                    print("[Server] エコーメッセージ送信")

                elif rtype == RECORD_TYPE_FILE_META:
                    # ファイルメタ情報（暗号化済み）を受信
                    try:
                        meta_plain = decrypt_app_data(current_key, payload)
                        meta = json.loads(meta_plain.decode("utf-8"))
                    except Exception as e:
                        print("[Server] ファイルメタ情報の復号/解析に失敗:", e)
                        continue

                    filename = meta.get("filename") or "received.bin"
                    filesize = int(meta.get("filesize") or 0)
                    if filesize <= 0:
                        print("[Server] 警告: filesize が 0 以下です。")
                    safe_name = filename.replace("/", "_").replace("\\", "_")
                    file_path = f"received_{safe_name}"

                    try:
                        file_out = open(file_path, "wb")
                    except Exception as e:
                        print("[Server] ファイルオープンに失敗:", e)
                        file_out = None
                        file_hash = None
                        remaining_bytes = 0
                        continue

                    remaining_bytes = filesize
                    file_hash = hashlib.sha256()
                    print(f"[Server] ファイル受信開始: {file_path} ({filesize} bytes)")

                elif rtype == RECORD_TYPE_FILE_CHUNK:
                    # ファイル本体チャンク
                    if file_out is None:
                        print("[Server] ファイルメタ情報なしで FILE_CHUNK を受信しました。無視します。")
                        continue

                    try:
                        chunk_plain = decrypt_app_data(current_key, payload)
                    except Exception as e:
                        print("[Server] ファイルチャンク復号に失敗:", e)
                        continue

                    file_out.write(chunk_plain)
                    if file_hash is not None:
                        file_hash.update(chunk_plain)

                    remaining_bytes -= len(chunk_plain)
                    if remaining_bytes > 0:
                        print(f"[Server] 受信中... 残り {remaining_bytes} bytes")
                    else:
                        file_out.close()
                        file_out = None
                        digest = file_hash.hexdigest() if file_hash is not None else "(no hash)"
                        print("[Server] ファイル受信完了:")
                        print(f"  Path : {file_path}")
                        print(f"  SHA256: {digest}")
                        remaining_bytes = 0
                        file_hash = None
                        file_path = None

                elif rtype == RECORD_TYPE_KEY_UPDATE:
                    # 鍵更新
                    current_key = update_application_key(current_key)
                    print("[Server] KeyUpdate 受信 → アプリケーション鍵を更新しました。")

                elif rtype == RECORD_TYPE_ALERT:
                    # 終了通知など（簡易実装）
                    if payload == b"close_notify":
                        print("[Server] close_notify 受信。接続を終了します。")
                        break
                    else:
                        print("[Server] Alert 受信:", payload)
                else:
                    print(f"[Server] 未知のレコードタイプを受信: {rtype}")


if __name__ == "__main__":
    main()
