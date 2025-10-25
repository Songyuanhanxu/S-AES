"""
S-AES (Simplified AES) Web界面模块
================================
本模块提供了S-AES算法的Web界面，使用Flask框架实现。
"""
from flask import Flask, render_template, request, jsonify
import os
import json
import secrets

# 导入核心功能和工具
from src.saes_core import (
    block_encode, block_decode, int_to_hex16, hex16_to_int
)
from src.saes_utils import (
    double_encode, double_decrypt_block,
    triple_encrypt_block_32bit, triple_decrypt_block_32bit,
    triple_encrypt_block_48bit, triple_decrypt_block_48bit,
    mitm_attack,
    encrypt_cbc, decrypt_cbc,
    bytes_to_blocks, blocks_to_bytes,
    ascii_encode, decrypt_ascii_string
)

# 获取项目根目录
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 创建Flask应用，指定模板和静态文件目录
app = Flask(__name__, 
           template_folder=os.path.join(ROOT_DIR, 'templates'),
           static_folder=os.path.join(ROOT_DIR, 'static'))

# 确保templates目录存在
templates_dir = os.path.join(ROOT_DIR, 'templates')
if not os.path.exists(templates_dir):
    os.makedirs(templates_dir)

# 确保static目录存在
static_dir = os.path.join(ROOT_DIR, 'static')
if not os.path.exists(static_dir):
    os.makedirs(static_dir)

@app.route('/')
def index():
    """渲染主页"""
    return render_template('index.html')

@app.route('/api/encrypt_block', methods=['POST'])
def api_encrypt_block():
    """API: 加密单个16位块"""
    try:
        data = request.get_json()
        plaintext_hex = data.get('plaintext', '')
        key_hex = data.get('key', '')
        
        # 验证输入
        if not plaintext_hex or not key_hex:
            return jsonify({'error': '明文和密钥不能为空'}), 400
            
        try:
            plaintext = hex16_to_int(plaintext_hex)
            key = hex16_to_int(key_hex)
        except ValueError:
            return jsonify({'error': '输入格式错误，请提供有效的十六进制字符串'}), 400
            
        # 执行加密
        ciphertext = block_encode(plaintext, key)
        
        return jsonify({
            'ciphertext': int_to_hex16(ciphertext),
            'plaintext': plaintext_hex,
            'key': key_hex
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/decrypt_block', methods=['POST'])
def api_decrypt_block():
    """API: 解密单个16位块"""
    try:
        data = request.get_json()
        ciphertext_hex = data.get('ciphertext', '')
        key_hex = data.get('key', '')
        
        # 验证输入
        if not ciphertext_hex or not key_hex:
            return jsonify({'error': '密文和密钥不能为空'}), 400
            
        try:
            ciphertext = hex16_to_int(ciphertext_hex)
            key = hex16_to_int(key_hex)
        except ValueError:
            return jsonify({'error': '输入格式错误，请提供有效的十六进制字符串'}), 400
            
        # 执行解密
        plaintext = block_decode(ciphertext, key)
        
        return jsonify({
            'plaintext': int_to_hex16(plaintext),
            'ciphertext': ciphertext_hex,
            'key': key_hex
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/double_encrypt', methods=['POST'])
def api_double_encrypt():
    """API: 双重加密"""
    try:
        data = request.get_json()
        plaintext_hex = data.get('plaintext', '')
        key_hex = data.get('key', '')
        
        # 验证输入
        if not plaintext_hex or not key_hex:
            return jsonify({'error': '明文和密钥不能为空'}), 400
            
        try:
            plaintext = hex16_to_int(plaintext_hex)
            key = int(key_hex, 16) & 0xFFFFFFFF  # 32位密钥
        except ValueError:
            return jsonify({'error': '输入格式错误，请提供有效的十六进制字符串'}), 400
            
        # 执行双重加密
        ciphertext = double_encode(plaintext, key)
        
        return jsonify({
            'ciphertext': int_to_hex16(ciphertext),
            'plaintext': plaintext_hex,
            'key': key_hex
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/double_decrypt', methods=['POST'])
def api_double_decrypt():
    """API: 双重解密"""
    try:
        data = request.get_json()
        ciphertext_hex = data.get('ciphertext', '')
        key_hex = data.get('key', '')
        
        # 验证输入
        if not ciphertext_hex or not key_hex:
            return jsonify({'error': '密文和密钥不能为空'}), 400
            
        try:
            ciphertext = hex16_to_int(ciphertext_hex)
            key = int(key_hex, 16) & 0xFFFFFFFF  # 32位密钥
        except ValueError:
            return jsonify({'error': '输入格式错误，请提供有效的十六进制字符串'}), 400
            
        # 执行双重解密
        plaintext = double_decrypt_block(ciphertext, key)
        
        return jsonify({
            'plaintext': int_to_hex16(plaintext),
            'ciphertext': ciphertext_hex,
            'key': key_hex
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/triple_encrypt', methods=['POST'])
def api_triple_encrypt():
    """API: 三重加密"""
    try:
        data = request.get_json()
        plaintext_hex = data.get('plaintext', '')
        key_hex = data.get('key', '')
        mode = data.get('mode', 1)  # 默认使用模式1
        
        # 验证输入
        if not plaintext_hex or not key_hex:
            return jsonify({'error': '明文和密钥不能为空'}), 400
            
        try:
            plaintext = hex16_to_int(plaintext_hex)
            if mode == 1:
                key = int(key_hex, 16) & 0xFFFFFFFF  # 32位密钥
                ciphertext = triple_encrypt_block_32bit(plaintext, key)
            else:
                key = int(key_hex, 16) & 0xFFFFFFFFFFFF  # 48位密钥
                ciphertext = triple_encrypt_block_48bit(plaintext, key)
        except ValueError:
            return jsonify({'error': '输入格式错误，请提供有效的十六进制字符串'}), 400
            
        return jsonify({
            'ciphertext': int_to_hex16(ciphertext),
            'plaintext': plaintext_hex,
            'key': key_hex,
            'mode': mode
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/triple_decrypt', methods=['POST'])
def api_triple_decrypt():
    """API: 三重解密"""
    try:
        data = request.get_json()
        ciphertext_hex = data.get('ciphertext', '')
        key_hex = data.get('key', '')
        mode = data.get('mode', 1)  # 默认使用模式1
        
        # 验证输入
        if not ciphertext_hex or not key_hex:
            return jsonify({'error': '密文和密钥不能为空'}), 400
            
        try:
            ciphertext = hex16_to_int(ciphertext_hex)
            if mode == 1:
                key = int(key_hex, 16) & 0xFFFFFFFF  # 32位密钥
                plaintext = triple_decrypt_block_32bit(ciphertext, key)
            else:
                key = int(key_hex, 16) & 0xFFFFFFFFFFFF  # 48位密钥
                plaintext = triple_decrypt_block_48bit(ciphertext, key)
        except ValueError:
            return jsonify({'error': '输入格式错误，请提供有效的十六进制字符串'}), 400
            
        return jsonify({
            'plaintext': int_to_hex16(plaintext),
            'ciphertext': ciphertext_hex,
            'key': key_hex,
            'mode': mode
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/encrypt_text', methods=['POST'])
def api_encrypt_text():
    """API: 加密文本（ASCII模式）"""
    try:
        data = request.get_json()
        text = data.get('text', '')
        key_hex = data.get('key', '')
        
        # 验证输入
        if not text or not key_hex:
            return jsonify({'error': '文本和密钥不能为空'}), 400
            
        try:
            key = hex16_to_int(key_hex)
        except ValueError:
            return jsonify({'error': '输入格式错误，请提供有效的十六进制字符串'}), 400
            
        # 执行ASCII字符串加密
        cipher_text = ascii_encode(text, key)
        
        return jsonify({
            'text': cipher_text,
            'key': key_hex
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/decrypt_text', methods=['POST'])
def api_decrypt_text():
    """API: 解密文本（ASCII模式）"""
    try:
        data = request.get_json()
        ciphertext = data.get('text', '')
        key_hex = data.get('key', '')
        
        # 验证输入
        if not ciphertext or not key_hex:
            return jsonify({'error': '密文和密钥不能为空'}), 400
            
        try:
            key = hex16_to_int(key_hex)
        except ValueError:
            return jsonify({'error': '输入格式错误，请提供有效的十六进制字符串'}), 400
            
        # 执行ASCII字符串解密
        plain_text = decrypt_ascii_string(ciphertext, key)
            
        return jsonify({
            'text': plain_text,
            'key': key_hex
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/encrypt_cbc', methods=['POST'])
def api_encrypt_cbc():
    """API: CBC模式加密"""
    try:
        data = request.get_json()
        text = data.get('text', '')
        key_hex = data.get('key', '')
        iv_hex = data.get('iv')
        
        # 验证输入
        if not text or not key_hex:
            return jsonify({'error': '文本和密钥不能为空'}), 400
            
        try:
            key = hex16_to_int(key_hex)
            iv = hex16_to_int(iv_hex) if iv_hex else None
        except ValueError:
            return jsonify({'error': '输入格式错误，请提供有效的十六进制字符串'}), 400
            
        # 执行CBC模式加密
        cipher_bytes, iv_used = encrypt_cbc(text.encode('utf-8'), key, iv)
        
        return jsonify({
            'ciphertext': cipher_bytes.hex().upper(),
            'iv': int_to_hex16(iv_used),
            'key': key_hex
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/decrypt_cbc', methods=['POST'])
def api_decrypt_cbc():
    """API: CBC模式解密"""
    try:
        data = request.get_json()
        ciphertext_hex = data.get('ciphertext', '')
        key_hex = data.get('key', '')
        iv_hex = data.get('iv', '')
        
        # 验证输入
        if not ciphertext_hex or not key_hex or not iv_hex:
            return jsonify({'error': '密文、密钥和IV不能为空'}), 400
            
        try:
            key = hex16_to_int(key_hex)
            iv = hex16_to_int(iv_hex)
            cipher_bytes = bytes.fromhex(ciphertext_hex)
        except ValueError:
            return jsonify({'error': '输入格式错误，请提供有效的十六进制字符串'}), 400
            
        # 执行CBC模式解密
        plain_bytes = decrypt_cbc(cipher_bytes, key, iv)
        
        # 始终尝试显示文本结果，即使包含乱码
        text = plain_bytes.decode('utf-8', errors='replace')
            
        return jsonify({
            'plaintext': text,
            'ciphertext': ciphertext_hex,
            'iv': iv_hex,
            'key': key_hex
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/mitm_attack', methods=['POST'])
def api_mitm_attack():
    """API: 中间相遇攻击"""
    try:
        data = request.get_json()
        plaintext_hex = data.get('plaintext', '')
        ciphertext_hex = data.get('ciphertext', '')
        
        # 验证输入
        if not plaintext_hex or not ciphertext_hex:
            return jsonify({'error': '明文和密文不能为空'}), 400
            
        try:
            plaintext = hex16_to_int(plaintext_hex)
            ciphertext = hex16_to_int(ciphertext_hex)
        except ValueError:
            return jsonify({'error': '输入格式错误，请提供有效的十六进制字符串'}), 400
            
        # 执行中间相遇攻击
        results = mitm_attack(plaintext, ciphertext)
        
        # 格式化结果
        formatted_results = []
        for k1, k2 in results:
            formatted_results.append({
                'k1': int_to_hex16(k1),
                'k2': int_to_hex16(k2),
                'key': int_to_hex16((k1 << 16) | k2)
            })
            
        return jsonify({
            'results': formatted_results,
            'count': len(results),
            'plaintext': plaintext_hex,
            'ciphertext': ciphertext_hex
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


def start_web_app(host='127.0.0.1', port=5000, debug=False):
    """启动Web应用"""
    print(f"S-AES Web界面启动在 http://{host}:{port}/")
    app.run(host=host, port=port, debug=debug)

if __name__ == "__main__":
    # 当作为独立程序运行时，启动Web应用
    start_web_app(debug=True)
