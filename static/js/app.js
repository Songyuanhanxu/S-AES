/**
 * S-AES Web界面主脚本
 */

// 等待DOM加载完成
document.addEventListener('DOMContentLoaded', function() {
    // 初始化暗黑模式
    initDarkMode();
    
    // 初始化工具提示
    initTooltips();
    
    // 绑定事件处理器
    bindEventHandlers();
    
    // 初始化多重加密类型选择器
    initMultiEncryptionTypeHandler();
});

/**
 * 初始化暗黑模式
 */
function initDarkMode() {
    // 创建暗黑模式切换按钮
    const darkModeToggle = document.createElement('div');
    darkModeToggle.className = 'dark-mode-toggle';
    darkModeToggle.innerHTML = '<i class="fas fa-moon"></i>';
    document.body.appendChild(darkModeToggle);
    
    // 检查本地存储中的暗黑模式设置
    const isDarkMode = localStorage.getItem('darkMode') === 'true';
    if (isDarkMode) {
        document.body.classList.add('dark-mode');
        darkModeToggle.innerHTML = '<i class="fas fa-sun"></i>';
    }
    
    // 绑定暗黑模式切换事件
    darkModeToggle.addEventListener('click', function() {
        document.body.classList.toggle('dark-mode');
        const isDark = document.body.classList.contains('dark-mode');
        localStorage.setItem('darkMode', isDark);
        darkModeToggle.innerHTML = isDark ? '<i class="fas fa-sun"></i>' : '<i class="fas fa-moon"></i>';
    });
}

/**
 * 初始化工具提示
 */
function initTooltips() {
    // 添加工具提示到需要解释的元素
    addTooltip('basic-input', '输入4位十六进制数据，例如: 0123');
    addTooltip('basic-key', '输入4位十六进制密钥，例如: 3A94');
    addTooltip('multi-type', '选择多重加密类型，不同类型需要不同长度的密钥');
}

/**
 * 添加工具提示到指定元素
 */
function addTooltip(elementId, text) {
    const element = document.getElementById(elementId);
    if (!element) return;
    
    const label = element.previousElementSibling;
    if (label && label.tagName === 'LABEL') {
        const tooltip = document.createElement('span');
        tooltip.className = 'tooltip';
        tooltip.innerHTML = '<i class="fas fa-question-circle"></i><span class="tooltip-text">' + text + '</span>';
        label.appendChild(tooltip);
    }
}

/**
 * 绑定所有事件处理器
 */
function bindEventHandlers() {
    // 第1关：基本加密/解密
    document.getElementById('basic-encrypt-btn')?.addEventListener('click', async function() {
        await handleBasicOperation('encrypt');
    });
    
    document.getElementById('basic-decrypt-btn')?.addEventListener('click', async function() {
        await handleBasicOperation('decrypt');
    });
    
    
    // 第3关：文本加密/解密
    document.getElementById('text-encrypt-btn')?.addEventListener('click', async function() {
        await handleTextOperation('encrypt');
    });
    
    document.getElementById('text-decrypt-btn')?.addEventListener('click', async function() {
        await handleTextOperation('decrypt');
    });
    
    // 第4关：多重加密
    document.getElementById('multi-encrypt-btn')?.addEventListener('click', async function() {
        await handleMultiOperation('encrypt');
    });
    
    document.getElementById('multi-decrypt-btn')?.addEventListener('click', async function() {
        await handleMultiOperation('decrypt');
    });
    
    // 第4关：中间相遇攻击
    document.getElementById('mitm-btn')?.addEventListener('click', async function() {
        await handleMitmAttack();
    });
    
    // 第5关：CBC模式
    document.getElementById('generate-iv-btn')?.addEventListener('click', function() {
        generateRandomIV();
    });
    
    document.getElementById('cbc-encrypt-btn')?.addEventListener('click', async function() {
        await handleCBCOperation('encrypt');
    });
    
    document.getElementById('cbc-decrypt-btn')?.addEventListener('click', async function() {
        await handleCBCOperation('decrypt');
    });
    
    // 添加输入验证
    addInputValidation('basic-input', validateHex, 4);
    addInputValidation('basic-key', validateHex, 4);
    addInputValidation('text-key', validateHex, 4);
    addInputValidation('multi-input', validateHex, 4);
    addInputValidation('mitm-plaintext', validateHex, 4);
    addInputValidation('mitm-ciphertext', validateHex, 4);
    addInputValidation('cbc-key', validateHex, 4);
    addInputValidation('cbc-iv', validateHex, 4);
}

/**
 * 初始化多重加密类型选择器
 */
function initMultiEncryptionTypeHandler() {
    const typeSelector = document.getElementById('multi-type');
    const keyLabel = document.getElementById('multi-key-label');
    const keyInput = document.getElementById('multi-key');
    
    if (typeSelector && keyLabel && keyInput) {
        typeSelector.addEventListener('change', function() {
            const type = this.value;
            if (type === 'double' || type === 'triple1') {
                keyLabel.textContent = '32位十六进制密钥:';
                keyInput.placeholder = '例如: 12345678';
                keyInput.maxLength = 8;
            } else if (type === 'triple2') {
                keyLabel.textContent = '48位十六进制密钥:';
                keyInput.placeholder = '例如: 123456789ABC';
                keyInput.maxLength = 12;
            }
        });
    }
}

/**
 * 添加输入验证
 */
function addInputValidation(elementId, validationFunc, length) {
    const element = document.getElementById(elementId);
    if (!element) return;
    
    element.addEventListener('input', function() {
        const error = validationFunc(this.value, length);
        const errorElement = document.getElementById(elementId + '-error');
        if (errorElement) {
            errorElement.textContent = error || '';
            errorElement.style.display = error ? 'block' : 'none';
        }
    });
}

/**
 * 验证十六进制输入
 */
function validateHex(input, length) {
    const value = input.trim().toUpperCase();
    if (!value) return '';
    if (value.length !== length) return `必须是${length}位十六进制`;
    if (!/^[0-9A-F]+$/.test(value)) return '只能包含0-9和A-F';
    return null;
}

/**
 * 处理基本加密/解密操作
 */
async function handleBasicOperation(type) {
    const input = document.getElementById('basic-input').value.trim().toUpperCase();
    const key = document.getElementById('basic-key').value.trim().toUpperCase();
    
    // 验证输入
    const inputError = validateHex(input, 4);
    const keyError = validateHex(key, 4);
    
    showError('basic-input-error', inputError);
    showError('basic-key-error', keyError);
    
    if (!inputError && !keyError) {
        try {
            const url = type === 'encrypt' ? '/api/encrypt_block' : '/api/decrypt_block';
            const data = type === 'encrypt' ? 
                { plaintext: input, key: key } : 
                { ciphertext: input, key: key };
            
            const btn = document.getElementById(type === 'encrypt' ? 'basic-encrypt-btn' : 'basic-decrypt-btn');
            const originalText = btn.innerHTML;
            
            // 显示加载状态
            btn.innerHTML = '<span class="loading"></span>处理中...';
            btn.disabled = true;
            
            const result = await sendRequest(url, data);
            
            // 恢复按钮状态
            btn.innerHTML = originalText;
            btn.disabled = false;
            
            // 显示结果
            const resultText = type === 'encrypt' ? 
                `明文: ${result.plaintext}\n密钥: ${result.key}\n密文: ${result.ciphertext}` : 
                `密文: ${result.ciphertext}\n密钥: ${result.key}\n明文: ${result.plaintext}`;
            showResult('basic-result', resultText, true);
        } catch (error) {
            showResult('basic-result', `错误: ${error.message}`, true);
        }
    }
}


/**
 * 处理文本加密/解密
 */
async function handleTextOperation(type) {
    const text = document.getElementById('text-input').value;
    const key = document.getElementById('text-key').value.trim().toUpperCase();
    
    // 验证输入
    const keyError = validateHex(key, 4);
    showError('text-key-error', keyError);
    
    if (!text) {
        showResult('text-result', `错误: ${type === 'encrypt' ? '文本' : '密文'}不能为空`, true);
        return;
    }
    
    if (!keyError) {
        try {
            const url = type === 'encrypt' ? '/api/encrypt_text' : '/api/decrypt_text';
            const data = { text: text, key: key };
            
            const btn = document.getElementById(type === 'encrypt' ? 'text-encrypt-btn' : 'text-decrypt-btn');
            const originalText = btn.innerHTML;
            
            // 显示加载状态
            btn.innerHTML = '<span class="loading"></span>处理中...';
            btn.disabled = true;
            
            const result = await sendRequest(url, data);
            
            // 恢复按钮状态
            btn.innerHTML = originalText;
            btn.disabled = false;
            
            // 显示结果
            const resultText = `${type === 'encrypt' ? '加密' : '解密'}结果:\n${result.text}`;
            showResult('text-result', resultText, true);
        } catch (error) {
            showResult('text-result', `错误: ${error.message}`, true);
        }
    }
}

/**
 * 处理多重加密/解密
 */
async function handleMultiOperation(type) {
    const encType = document.getElementById('multi-type').value;
    const input = document.getElementById('multi-input').value.trim().toUpperCase();
    const key = document.getElementById('multi-key').value.trim().toUpperCase();
    
    // 验证输入
    const inputError = validateHex(input, 4);
    
    let keyLength = 8; // 默认双重加密需要8位十六进制密钥
    if (encType === 'triple2') {
        keyLength = 12; // 三重加密模式2需要12位十六进制密钥
    }
    
    const keyError = validateHex(key, keyLength);
    
    showError('multi-input-error', inputError);
    showError('multi-key-error', keyError);
    
    if (!inputError && !keyError) {
        try {
            let url;
            let data;
            
            if (encType === 'double') {
                url = type === 'encrypt' ? '/api/double_encrypt' : '/api/double_decrypt';
                data = type === 'encrypt' ? 
                    { plaintext: input, key: key } : 
                    { ciphertext: input, key: key };
            } else {
                url = type === 'encrypt' ? '/api/triple_encrypt' : '/api/triple_decrypt';
                data = type === 'encrypt' ? 
                    { plaintext: input, key: key, mode: encType === 'triple1' ? 1 : 2 } : 
                    { ciphertext: input, key: key, mode: encType === 'triple1' ? 1 : 2 };
            }
            
            const btn = document.getElementById(type === 'encrypt' ? 'multi-encrypt-btn' : 'multi-decrypt-btn');
            const originalText = btn.innerHTML;
            
            // 显示加载状态
            btn.innerHTML = '<span class="loading"></span>处理中...';
            btn.disabled = true;
            
            const result = await sendRequest(url, data);
            
            // 恢复按钮状态
            btn.innerHTML = originalText;
            btn.disabled = false;
            
            // 显示结果
            const resultText = type === 'encrypt' ? 
                `明文: ${result.plaintext}\n密钥: ${result.key}\n密文: ${result.ciphertext}` : 
                `密文: ${result.ciphertext}\n密钥: ${result.key}\n明文: ${result.plaintext}`;
            showResult('multi-result', resultText, true);
        } catch (error) {
            showResult('multi-result', `错误: ${error.message}`, true);
        }
    }
}

/**
 * 处理中间相遇攻击
 */
async function handleMitmAttack() {
    const plaintext = document.getElementById('mitm-plaintext').value.trim().toUpperCase();
    const ciphertext = document.getElementById('mitm-ciphertext').value.trim().toUpperCase();
    
    // 验证输入
    const plaintextError = validateHex(plaintext, 4);
    const ciphertextError = validateHex(ciphertext, 4);
    
    showError('mitm-plaintext-error', plaintextError);
    showError('mitm-ciphertext-error', ciphertextError);
    
    if (!plaintextError && !ciphertextError) {
        try {
            const btn = document.getElementById('mitm-btn');
            const originalText = btn.innerHTML;
            
            // 显示加载状态
            btn.innerHTML = '<span class="loading"></span>攻击中...';
            btn.disabled = true;
            
            // 显示正在攻击的信息
            showResult('mitm-result', '正在进行中间相遇攻击，这可能需要一些时间...', true);
            
            const result = await sendRequest('/api/mitm_attack', {
                plaintext: plaintext,
                ciphertext: ciphertext
            });
            
            // 恢复按钮状态
            btn.innerHTML = originalText;
            btn.disabled = false;
            
            // 格式化结果
            let resultText = `找到 ${result.count} 个可能的密钥对:\n\n`;
            
            if (result.results.length > 0) {
                resultText += "密钥对列表 (K1, K2):\n";
                result.results.forEach((pair, index) => {
                    resultText += `${index + 1}. K1=${pair.k1}, K2=${pair.k2} -> 完整密钥: ${pair.key}\n`;
                });
            } else {
                resultText += "未找到匹配的密钥对。";
            }
            
            showResult('mitm-result', resultText, true);
        } catch (error) {
            showResult('mitm-result', `错误: ${error.message}`, true);
        }
    }
}

/**
 * 生成随机IV
 */
function generateRandomIV() {
    const iv = Math.floor(Math.random() * 65536).toString(16).toUpperCase().padStart(4, '0');
    document.getElementById('cbc-iv').value = iv;
}

/**
 * 处理CBC模式操作
 */
async function handleCBCOperation(type) {
    const text = document.getElementById('cbc-input').value;
    const key = document.getElementById('cbc-key').value.trim().toUpperCase();
    const iv = document.getElementById('cbc-iv').value.trim().toUpperCase();
    
    // 验证输入
    const keyError = validateHex(key, 4);
    const ivError = validateHex(iv, 4);
    
    showError('cbc-key-error', keyError);
    showError('cbc-iv-error', ivError);
    
    if (!text) {
        showResult('cbc-result', `错误: ${type === 'encrypt' ? '文本' : '密文'}不能为空`, true);
        return;
    }
    
    if (!keyError && !ivError) {
        try {
            const url = type === 'encrypt' ? '/api/encrypt_cbc' : '/api/decrypt_cbc';
            const data = type === 'encrypt' ? 
                { text: text, key: key, iv: iv } : 
                { ciphertext: text, key: key, iv: iv };
            
            const btn = document.getElementById(type === 'encrypt' ? 'cbc-encrypt-btn' : 'cbc-decrypt-btn');
            const originalText = btn.innerHTML;
            
            // 显示加载状态
            btn.innerHTML = '<span class="loading"></span>处理中...';
            btn.disabled = true;
            
            const result = await sendRequest(url, data);
            
            // 恢复按钮状态
            btn.innerHTML = originalText;
            btn.disabled = false;
            
            // 显示结果
            let resultText;
            if (type === 'encrypt') {
                resultText = `CBC加密结果:\n密文(十六进制): ${result.ciphertext}\nIV: ${result.iv}`;
            } else {
                resultText = `CBC解密结果:\n${result.plaintext}`;
            }
            showResult('cbc-result', resultText, true);
        } catch (error) {
            showResult('cbc-result', `错误: ${error.message}`, true);
        }
    }
}


/**
 * 发送API请求
 */
async function sendRequest(url, data) {
    try {
        const response = await fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(data)
        });
        
        const result = await response.json();
        if (!response.ok) {
            throw new Error(result.error || '请求失败');
        }
        return result;
    } catch (error) {
        throw error;
    }
}

/**
 * 显示错误信息
 */
function showError(elementId, message) {
    const element = document.getElementById(elementId);
    if (element) {
        element.textContent = message || '';
        element.style.display = message ? 'block' : 'none';
    }
}

/**
 * 显示结果
 */
function showResult(elementId, message, animate = false) {
    const element = document.getElementById(elementId);
    if (element) {
        element.textContent = message;
        element.style.display = 'block';
        
        if (animate) {
            element.classList.remove('show');
            // 触发重绘
            void element.offsetWidth;
            element.classList.add('show');
        }
    }
}
