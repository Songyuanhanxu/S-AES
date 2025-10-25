"""
S-AES (Simplified AES) 工具模块
==============================
本模块提供了S-AES算法的扩展功能，包括多重加密、CBC模式和中间相遇攻击。
"""
import secrets
from typing import List, Tuple, Dict, Optional

# 导入核心功能
from src.saes_core import (
    block_encode, block_decode, int_to_hex16, hex16_to_int
)


# 辅助：分组、填充（用于 ASCII / 长消息）
def bytes_to_blocks(data: bytes) -> List[int]:
    """
    把 bytes分为16-bit blocks
    参数:
        data: 输入字节序列
    返回:
        16位块列表
    """
    if len(data) % 2 == 0:
        pad_len = 2
    else:
        pad_len = 2 - (len(data) % 2)
    # PKCS#7 style for 2-byte block: pad with pad_len repeated bytes
    padded = data + bytes([pad_len]) * pad_len
    blocks = []
    for i in range(0, len(padded), 2):
        blocks.append((padded[i] << 8) | padded[i+1])
    return blocks

def blocks_to_bytes(blocks: List[int]) -> bytes:
    """
    将16-bit blocks 组合为byte
    参数:
        blocks: 16位块列表
    返回:
        移除填充后的字节序列
    """
    b = bytearray()
    for blk in blocks:
        b.append((blk >> 8) & 0xFF)
        b.append(blk & 0xFF)
    # remove padding: last byte indicates pad length
    pad_len = b[-1]
    if 1 <= pad_len <= 2:
        return bytes(b[:-pad_len])
    return bytes(b)

def ascii_encode(plaintext: str, key16: int) -> str:
    """
    加密ASCII字符串，返回ASCII字符串（可能是乱码）
    参数:
        plaintext: ASCII字符串
        key16: 16位密钥
    返回:
        加密后的ASCII字符串
    """
    # 将文本转换为字节
    text_bytes = plaintext.encode('ascii', errors='replace')
    
    # 分组为16位块
    blocks = bytes_to_blocks(text_bytes)
    
    # 逐块加密
    cipher_blocks = []
    for block in blocks:
        cipher_blocks.append(block_encode(block, key16))
    
    # 转换回字节
    cipher_bytes = bytearray()
    for block in cipher_blocks:
        cipher_bytes.append((block >> 8) & 0xFF)
        cipher_bytes.append(block & 0xFF)
    
    # 转换为ASCII字符串
    return cipher_bytes.decode('ascii', errors='replace')

def decrypt_ascii_string(ciphertext: str, key16: int) -> str:
    """
    解密ASCII字符串
    参数:
        ciphertext: 加密后的ASCII字符串
        key16: 16位密钥
    返回:
        解密后的ASCII字符串
    """
    # 将密文转换为字节
    cipher_bytes = ciphertext.encode('ascii', errors='replace')
    
    # 分组为16位块
    blocks = []
    for i in range(0, len(cipher_bytes), 2):
        if i + 1 < len(cipher_bytes):
            blocks.append((cipher_bytes[i] << 8) | cipher_bytes[i+1])
        else:
            blocks.append((cipher_bytes[i] << 8))
    
    # 逐块解密
    plain_blocks = []
    for block in blocks:
        plain_blocks.append(block_decode(block, key16))
    
    # 转换回字节并移除填充
    result_bytes = blocks_to_bytes(plain_blocks)
    
    # 转换为ASCII字符串
    return result_bytes.decode('ascii', errors='replace')


def double_encode(block16: int, key32: int) -> int:
    """
    双重加密：输入 32-bit key (K1|K2)，采用 E(K2,E(K1,P))
    """
    k1 = (key32 >> 16) & 0xFFFF
    k2 = key32 & 0xFFFF
    return block_encode(block_encode(block16, k1), k2)

def double_decrypt_block(block16: int, key32: int) -> int:
    """
    双重解密：输入 32-bit key (K1|K2)，采用 D(K1,D(K2,C))
    """
    k1 = (key32 >> 16) & 0xFFFF
    k2 = key32 & 0xFFFF
    return block_decode(block_decode(block16, k2), k1)

def triple_encrypt_block_32bit(block16: int, key32: int) -> int:
    """
    三重加密: 32-bit Key (K1|K2)，采用 E(K1,D(K2,E(K1,P)))
    """
    k1 = (key32 >> 16) & 0xFFFF
    k2 = key32 & 0xFFFF
    return block_encode(block_decode(block_encode(block16, k1), k2), k1)

def triple_decrypt_block_32bit(block16: int, key32: int) -> int:
    """
    三重解密：32-bit Key (K1|K2)，采用 D(K1,E(K2,D(K1,C)))
    """
    k1 = (key32 >> 16) & 0xFFFF
    k2 = key32 & 0xFFFF
    return block_decode(block_encode(block_decode(block16, k1), k2), k1)

def triple_encrypt_block_48bit(block16: int, key48: int) -> int:
    """
    三重加密：48-bit Key K1|K2|K3，采用 E(K3,E(K2,E(K1,P)))
    """
    k1 = (key48 >> 32) & 0xFFFF
    k2 = (key48 >> 16) & 0xFFFF
    k3 = key48 & 0xFFFF
    return block_encode(block_encode(block_encode(block16, k1), k2), k3)

def triple_decrypt_block_48bit(block16: int, key48: int) -> int:
    """
    三重解密：48-bit Key K1|K2|K3，采用 D(K1,D(K2,D(K3,C)))
    """
    k1 = (key48 >> 32) & 0xFFFF
    k2 = (key48 >> 16) & 0xFFFF
    k3 = key48 & 0xFFFF
    return block_decode(block_decode(block_decode(block16, k3), k2), k1)

# 中间相遇攻击（Meet-in-the-middle）
def mitm_attack(plaintext: int, ciphertext: int) -> List[Tuple[int,int]]:
    """
    已知 (P,C)，寻找所有可能 (K1,K2) 使得 E(K1,P) == D(k2,C)
    """
    forward_map: Dict[int, List[int]] = {}
    # 先对所有 k1 计算中间值 X = E(k1,P)
    for k1 in range(0x0000, 0x10000):
        x = block_encode(plaintext, k1)
        lst = forward_map.get(x)
        if lst is None:
            forward_map[x] = [k1]
        else:
            lst.append(k1)
    results = []
    # 对所有 k2 计算 D(k2,C) 并匹配
    for k2 in range(0x0000, 0x10000):
        y = block_decode(ciphertext, k2)
        if y in forward_map:
            for k1 in forward_map[y]:
                results.append((k1, k2))
    return results


# CBC 模式（分组链）实现（适用于任意长度）
def encrypt_cbc(plaintext_bytes: bytes, key16: int, iv16: Optional[int] = None) -> Tuple[bytes, int]:
    """
    CBC模式加密：密码分组链模式
    参数:
        plaintext_bytes: 明文字节序列
        key16: 16位密钥
        iv16: 初始向量(可选)
    返回:
        (密文字节序列, 初始向量)
    """
    if iv16 is None:
        iv16 = secrets.randbelow(0x10000)
    blocks = bytes_to_blocks(plaintext_bytes)
    cipher_blocks = []
    prev = iv16
    for blk in blocks:
        x = blk ^ prev
        c = block_encode(x, key16)
        cipher_blocks.append(c)
        prev = c
    # 转为 bytes
    b = bytearray()
    for c in cipher_blocks:
        b.append((c >> 8) & 0xFF)
        b.append(c & 0xFF)
    return bytes(b), iv16

def decrypt_cbc(cipher_bytes: bytes, key16: int, iv16: int) -> bytes:
    """
    CBC解密
    参数:
        cipher_bytes: 密文字节序列
        key16: 16位密钥
        iv16: 初始向量
    返回:
        明文字节序列
    """
    # 将 cipher_bytes 每 2 字节分组为 blocks
    blocks = []
    for i in range(0, len(cipher_bytes), 2):
        blocks.append((cipher_bytes[i] << 8) | cipher_bytes[i+1])
    plain_blocks = []
    prev = iv16
    for c in blocks:
        p = block_decode(c, key16) ^ prev
        plain_blocks.append(p)
        prev = c
    return blocks_to_bytes(plain_blocks)