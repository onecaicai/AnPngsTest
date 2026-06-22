#!/usr/bin/env python3
"""
stego.py — 加密 + LSB 隐写 的隐蔽通讯实验工具

设计原则：先加密，再隐写。
  明文 --AES-GCM(scrypt派生密钥)--> 密文 --LSB嵌入--> 载体图片
即使有人怀疑图里藏了东西并把数据扒出来，没有口令也只是一堆密文。

数据布局（嵌入到像素 LSB 的字节流）：
  MAGIC(4) | salt(16) | nonce(12) | payload_len(4, big-endian) | ciphertext+tag(payload_len)

用法：
  python stego.py embed   cover.png  "secret message"  out.png  -p PASSWORD
  python stego.py embed   cover.png  --file msg.txt     out.png  -p PASSWORD
  python stego.py extract out.png    -p PASSWORD
  python stego.py capacity cover.png
  python stego.py lsb     out.png    lsb_view.png        # 可视化 LSB 平面
"""
import argparse
import struct
import sys
import numpy as np
from PIL import Image
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
import os

MAGIC = b"STG1"
HEADER_FIXED = 4 + 16 + 12 + 4  # magic + salt + nonce + length 字段，共 36 字节


# ---------- 加密 ----------
def derive_key(password: str, salt: bytes) -> bytes:
    """用 scrypt 从口令派生 32 字节密钥。scrypt 抗 GPU/ASIC 暴力破解。"""
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))


def encrypt(plaintext: bytes, password: str) -> bytes:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = derive_key(password, salt)
    ct = AESGCM(key).encrypt(nonce, plaintext, None)  # 返回 密文+认证标签
    payload = MAGIC + salt + nonce + struct.pack(">I", len(ct)) + ct
    return payload


def decrypt(payload: bytes, password: str) -> bytes:
    if payload[:4] != MAGIC:
        raise ValueError("没找到隐写标识：这张图可能没藏东西，或已被破坏/压缩。")
    salt = payload[4:20]
    nonce = payload[20:32]
    (ln,) = struct.unpack(">I", payload[32:36])
    ct = payload[36:36 + ln]
    if len(ct) < ln:
        raise ValueError("数据不完整：图片被裁剪或压缩了。")
    key = derive_key(password, salt)
    return AESGCM(key).decrypt(nonce, ct, None)  # 口令错或被篡改会在这里抛异常


# ---------- LSB 隐写 ----------
def bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def bits_to_bytes(bits: np.ndarray) -> bytes:
    return np.packbits(bits).tobytes()


def embed_lsb(img_path: str, payload: bytes, out_path: str):
    img = Image.open(img_path).convert("RGB")
    arr = np.array(img)
    flat = arr.reshape(-1)
    bits = bytes_to_bits(payload)

    if bits.size > flat.size:
        raise ValueError(
            f"载体太小：需要 {bits.size} bit，可用 {flat.size} bit。"
            f"换更大的图，或缩短消息。"
        )

    # 把每个字节的最低位替换成 payload 的一个 bit
    flat[:bits.size] = (flat[:bits.size] & 0xFE) | bits
    out = flat.reshape(arr.shape)
    # 必须存无损格式（PNG）。存 JPEG 会重压缩，LSB 全毁。
    Image.fromarray(out, "RGB").save(out_path, "PNG")


def extract_lsb(img_path: str) -> bytes:
    arr = np.array(Image.open(img_path).convert("RGB")).reshape(-1)
    all_lsb = (arr & 1).astype(np.uint8)

    # 先读固定头部，拿到 payload 长度
    head_bits = all_lsb[:HEADER_FIXED * 8]
    head = bits_to_bytes(head_bits)
    if head[:4] != MAGIC:
        raise ValueError("没找到隐写标识：这张图可能没藏东西，或已被破坏/压缩。")
    (ln,) = struct.unpack(">I", head[32:36])
    total_bytes = HEADER_FIXED + ln
    bits = all_lsb[:total_bytes * 8]
    return bits_to_bytes(bits)


# ---------- 实验辅助 ----------
def capacity(img_path: str):
    img = Image.open(img_path).convert("RGB")
    w, h = img.size
    total_bits = w * h * 3
    usable_bytes = total_bits // 8 - HEADER_FIXED
    # AES-GCM 自身开销：16字节tag。再去掉头部，就是大致明文上限
    plain_max = usable_bytes - 16
    print(f"图片尺寸    : {w} x {h}")
    print(f"原始容量    : {total_bits} bit = {total_bits//8} 字节")
    print(f"扣除协议头后: 约可藏 {plain_max} 字节明文 (~{plain_max//2} 个汉字)")
    print(f"隐蔽性提示  : 用满容量极易被隐写分析检测。建议只用 <10% 容量。")


def lsb_visualize(img_path: str, out_path: str):
    """把 LSB 平面放大成黑白图。藏了数据的区域会呈现随机噪点。"""
    arr = np.array(Image.open(img_path).convert("RGB"))
    lsb = (arr & 1) * 255
    Image.fromarray(lsb.astype(np.uint8), "RGB").save(out_path, "PNG")
    print(f"LSB 平面已保存到 {out_path}")
    print("解读：嵌入区域是均匀随机噪点，未嵌入区域往往保留原图结构痕迹——")
    print("      两者边界肉眼可见，正是隐写分析最容易抓的破绽。")


# ---------- CLI ----------
def main():
    p = argparse.ArgumentParser(description="加密+LSB隐写 隐蔽通讯实验工具")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("embed", help="嵌入消息")
    e.add_argument("cover")
    e.add_argument("message", nargs="?", default=None)
    e.add_argument("out")
    e.add_argument("--file", help="从文件读取消息内容")
    e.add_argument("-p", "--password", required=True)

    x = sub.add_parser("extract", help="提取消息")
    x.add_argument("image")
    x.add_argument("-p", "--password", required=True)

    c = sub.add_parser("capacity", help="估算容量")
    c.add_argument("image")

    l = sub.add_parser("lsb", help="可视化 LSB 平面")
    l.add_argument("image")
    l.add_argument("out")

    a = p.parse_args()

    if a.cmd == "embed":
        if a.file:
            with open(a.file, "rb") as f:
                plaintext = f.read()
        elif a.message is not None:
            plaintext = a.message.encode("utf-8")
        else:
            print("错误：需要提供 message 或 --file", file=sys.stderr)
            sys.exit(1)
        payload = encrypt(plaintext, a.password)
        embed_lsb(a.cover, payload, a.out)
        print(f"已嵌入 {len(plaintext)} 字节明文 -> {a.out}")
        print(f"载荷占用 {len(payload)} 字节（含加密开销）")

    elif a.cmd == "extract":
        payload = extract_lsb(a.image)
        plaintext = decrypt(payload, a.password)
        print("--- 提取的消息 ---")
        sys.stdout.flush()
        sys.stdout.buffer.write(plaintext)
        sys.stdout.buffer.write(b"\n")
        sys.stdout.flush()

    elif a.cmd == "capacity":
        capacity(a.image)

    elif a.cmd == "lsb":
        lsb_visualize(a.image, a.out)


if __name__ == "__main__":
    main()
