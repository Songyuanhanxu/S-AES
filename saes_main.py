"""
S-AES主程序
"""
import sys
import argparse

# 导入所有模块
from src.saes_core import (
    block_encode, block_decode,
    int_to_hex16, hex16_to_int
)
from src.saes_utils import (
    double_encode, double_decrypt_block,
    triple_encrypt_block_32bit, triple_decrypt_block_32bit,
    triple_encrypt_block_48bit, triple_decrypt_block_48bit,
    mitm_attack,
    encrypt_cbc, decrypt_cbc,
    ascii_encode, decrypt_ascii_string
)
from src.saes_web import start_web_app

def print_banner():
    """打印程序横幅"""
    banner = """
                    S-AES                 
    Simplified Advanced Encryption Standard 
    """
    print(banner)

def parse_args():
    """解析命令行参数"""
    p = argparse.ArgumentParser(description="S-AES 实验工具 — 五关测试")
    
    # 基本选项
    p.add_argument('--web', action='store_true', help='启动 Web 界面（第1关）')
    p.add_argument('--port', type=int, default=5000, help='Web 界面端口号（默认：5000）')
    p.add_argument('--interactive', '-i', action='store_true', help='启动交互式模式')
    p.add_argument('--version', action='store_true', help='显示版本信息')
    
    return p.parse_args()

def interactive_mode():
    """交互式模式"""
    print_banner()
    
    while True:
        print("\n请选择操作模式:")
        print("1. 启动Web界面")
        print("2. 单字节加密")
        print("3. 单字节解密")
        print("4. ASCII字符串加密")
        print("5. ASCII字符串解密")
        print("6. 双重加密")
        print("7. 双重解密")
        print("8. 三重加密")
        print("9. 三重解密")
        print("10. 中间相遇攻击")
        print("11. CBC模式加密")
        print("12. CBC模式解密")
        print("0. 退出程序")
        
        choice = input("\n请输入选项编号: ")

        #  0. 退出程序
        if choice == '0':
            print("感谢使用S-AES实验工具，再见!")
            break

        #  1. 启动Web界面
        elif choice == '1':
            start_web_app()
            break

        #  2. 单字节加密
        elif choice == '2':
            plaintext = input("请输入16位十六进制明文(如0123): ")
            key = input("请输入16位十六进制密钥(如3A94): ")
            try:
                p = hex16_to_int(plaintext)
                k = hex16_to_int(key)
                c = block_encode(p, k)
                print(f"\n加密结果: {int_to_hex16(c)}")
            except Exception as e:
                print(f"\n错误: {str(e)}")

        #   3. 单字节解密
        elif choice == '3':
            ciphertext = input("请输入16位十六进制密文(如C69B): ")
            key = input("请输入16位十六进制密钥(如3A94): ")
            try:
                c = hex16_to_int(ciphertext)
                k = hex16_to_int(key)
                p = block_decode(c, k)
                print(f"\n解密结果: {int_to_hex16(p)}")
            except Exception as e:
                print(f"\n错误: {str(e)}")

        #  4. ASCII字符串加密
        elif choice == '4':
            text = input("请输入ASCII字符串: ")
            key = input("请输入16位十六进制密钥(如3A94): ")
            try:
                k = hex16_to_int(key)
                cipher_text = ascii_encode(text, k)
                print(f"\nASCII字符串加密结果: {cipher_text}")
            except Exception as e:
                print(f"\n错误: {str(e)}")

        #  5. ASCII字符串解密
        elif choice == '5':
            ciphertext = input("请输入加密后的ASCII字符串: ")
            key = input("请输入16位十六进制密钥(如3A94): ")
            try:
                k = hex16_to_int(key)
                plain_text = decrypt_ascii_string(ciphertext, k)
                print(f"\nASCII字符串解密结果: {plain_text}")
            except Exception as e:
                print(f"\n错误: {str(e)}")

        #   6. 双重加密
        elif choice == '6':
            plaintext = input("请输入16位十六进制明文(如0123): ")
            key = input("请输入32位十六进制密钥(如12345678): ")
            try:
                p = hex16_to_int(plaintext)
                k = int(key, 16)
                c = double_encode(p, k)
                print(f"\n双重加密结果: {int_to_hex16(c)}")
            except Exception as e:
                print(f"\n错误: {str(e)}")

        #  7. 双重解密
        elif choice == '7':
            ciphertext = input("请输入16位十六进制密文(如C69B): ")
            key = input("请输入32位十六进制密钥(如12345678): ")
            try:
                c = hex16_to_int(ciphertext)
                k = int(key, 16)
                p = double_decrypt_block(c, k)
                print(f"\n双重解密结果: {int_to_hex16(p)}")
            except Exception as e:
                print(f"\n错误: {str(e)}")

        #  8. 三重加密
        elif choice == '8':
            plaintext = input("请输入16位十六进制明文(如0123): ")
            key_mode = input("请选择三重加密模式 (1: 32位密钥, 2: 48位密钥): ")
            
            if key_mode == '1':
                key = input("请输入32位十六进制密钥(如12345678): ")
                try:
                    p = hex16_to_int(plaintext)
                    k = int(key, 16)
                    c = triple_encrypt_block_32bit(p, k)
                    print(f"\n三重加密结果 (模式1): {int_to_hex16(c)}")
                except Exception as e:
                    print(f"\n错误: {str(e)}")
            else:
                key = input("请输入48位十六进制密钥(如123456789ABC): ")
                try:
                    p = hex16_to_int(plaintext)
                    k = int(key, 16)
                    c = triple_encrypt_block_48bit(p, k)
                    print(f"\n三重加密结果 (模式2): {int_to_hex16(c)}")
                except Exception as e:
                    print(f"\n错误: {str(e)}")

        #  9. 三重解密
        elif choice == '9':
            ciphertext = input("请输入16位十六进制密文(如C69B): ")
            key_mode = input("请选择三重解密模式 (1: 32位密钥, 2: 48位密钥): ")

            if key_mode == '1':
                key = input("请输入32位十六进制密钥(如12345678): ")
                try:
                    c = hex16_to_int(ciphertext)
                    k = int(key, 16)
                    p = triple_decrypt_block_32bit(c, k)
                    print(f"\n三重解密结果 (模式1): {int_to_hex16(p)}")
                except Exception as e:
                    print(f"\n错误: {str(e)}")
            else:
                key = input("请输入48位十六进制密钥(如123456789ABC): ")
                try:
                    c = hex16_to_int(ciphertext)
                    k = int(key, 16)
                    p = triple_decrypt_block_48bit(c, k)
                    print(f"\n三重解密结果 (模式2): {int_to_hex16(p)}")
                except Exception as e:
                    print(f"\n错误: {str(e)}")

        #  10. 中间相遇攻击
        elif choice == '10':
            plaintext = input("请输入16位十六进制明文(如0123): ")
            ciphertext = input("请输入16位十六进制密文(如C69B): ")
            
            try:
                print("\n使用中间相遇攻击...")
                p = hex16_to_int(plaintext)
                c = hex16_to_int(ciphertext)
                results = mitm_attack(p, c)
                    
                print(f"\n找到 {len(results)} 个匹配密钥对:")
                for i, (k1, k2) in enumerate(results):
                    print(f"{i+1}. K1={int_to_hex16(k1)}, K2={int_to_hex16(k2)} -> 完整密钥: {int_to_hex16((k1 << 16) | k2)}")
            except Exception as e:
                print(f"\n错误: {str(e)}")

        #  11. CBC模式加密
        elif choice == '11':
            text = input("请输入要加密的文本: ")
            key = input("请输入16位十六进制密钥(如3A94): ")
            iv = input("请输入16位十六进制IV(如0000，留空则随机生成): ")
            
            try:
                k = hex16_to_int(key)
                iv_int = hex16_to_int(iv) if iv else None
                
                cipher_bytes, used_iv = encrypt_cbc(text.encode('utf-8'), k, iv_int)
                
                print(f"\nCBC加密结果:")
                print(f"密文(十六进制): {cipher_bytes.hex().upper()}")
                print(f"IV: {int_to_hex16(used_iv)}")
            except Exception as e:
                print(f"\n错误: {str(e)}")
                
        #  12. CBC模式解密
        elif choice == '12':
            cipher_hex = input("请输入十六进制密文: ")
            key = input("请输入16位十六进制密钥(如3A94): ")
            iv = input("请输入16位十六进制IV(如0000): ")
            
            try:
                # 验证十六进制输入
                if not all(c in '0123456789ABCDEFabcdef' for c in cipher_hex):
                    raise ValueError("密文必须是有效的十六进制字符串，只包含0-9和A-F")
                
                c = bytes.fromhex(cipher_hex)
                k = hex16_to_int(key)
                iv_int = hex16_to_int(iv)
                
                plain_bytes = decrypt_cbc(c, k, iv_int)
                
                # 显示文本结果，即使包含乱码
                text = plain_bytes.decode('utf-8', errors='replace')
                print(f"\nCBC解密结果: {text}")
            except ValueError as e:
                print(f"\n错误: {str(e)}")
            except Exception as e:
                print(f"\n错误: {str(e)}")

def main():
    """主函数"""
    # 解析命令行参数
    args = parse_args()
    
    # 显示版本信息
    if args.version:
        print("S-AES 实验工具 v1.0.0")
        return
    
    # 如果没有参数，进入交互式模式
    if len(sys.argv) == 1:
        interactive_mode()
        return
    
    # 交互式模式
    if args.interactive:
        interactive_mode()
        return
        
    # Web界面
    if args.web:
        start_web_app(port=args.port)
        return
    
    print("请使用 --help 查看可用选项。")

if __name__ == "__main__":
    main()
