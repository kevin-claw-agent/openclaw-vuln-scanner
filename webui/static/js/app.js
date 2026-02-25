// OpenClaw Vulnerability Scanner Web UI - JavaScript

let socket = null;
let currentTaskId = null;
let vulnChart = null;
let scanResults = [];

// 初始化 Socket.IO 连接
document.addEventListener('DOMContentLoaded', function() {
    initSocket();
});

function initSocket() {
    socket = io();
    
    socket.on('connect', function() {
        console.log('Connected to server');
        addLog('已连接到服务器', 'info');
    });
    
    socket.on('disconnect', function() {
        console.log('Disconnected from server');
        addLog('与服务器断开连接', 'warning');
    });
    
    socket.on('scan_started', function(data) {
        addLog(`扫描任务 ${data.task_id.substring(0, 8)} 已启动`, 'success');
    });
    
    socket.on('scan_progress', function(data) {
        updateProgress(data.progress);
    });
    
    socket.on('scan_result', function(data) {
        addScanResult(data.result);
    });
    
    socket.on('scan_completed', function(data) {
        scanCompleted(data);
    });
    
    socket.on('scan_failed', function(data) {
        scanFailed(data);
    });
}

// 开始扫描
async function startScan() {
    const target = document.getElementById('targetInput').value.trim();
    const scanType = document.getElementById('scanType').value;
    
    if (!target) {
        alert('请输入目标 IP 或网段');
        return;
    }
    
    // 验证目标格式
    if (!isValidTarget(target)) {
        alert('请输入有效的 IP 地址或网段 (例如: 192.168.1.1 或 192.168.1.0/24)');
        return;
    }
    
    // 重置 UI
    resetUI();
    
    // 显示进度区域
    document.getElementById('progressSection').style.display = 'block';
    document.getElementById('emptyState').style.display = 'none';
    
    // 禁用开始按钮
    const btn = document.getElementById('startScanBtn');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> 扫描中...';
    
    addLog(`开始扫描目标: ${target}`, 'info');
    
    try {
        const response = await fetch('/api/scan', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                target: target,
                scan_type: scanType
            })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            currentTaskId = data.task_id;
            addLog(`任务 ID: ${currentTaskId.substring(0, 8)}`, 'info');
        } else {
            throw new Error(data.error || '启动扫描失败');
        }
    } catch (error) {
        console.error('Error:', error);
        addLog(`错误: ${error.message}`, 'error');
        resetButton();
    }
}

// 验证目标格式
function isValidTarget(target) {
    // IP 地址验证
    const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$/;
    // CIDR 验证
    const cidrRegex = /^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/;
    // 主机名验证 (简单)
    const hostnameRegex = /^[a-zA-Z0-9][-a-zA-Z0-9]*$/;
    
    return ipRegex.test(target) || cidrRegex.test(target) || hostnameRegex.test(target);
}

// 更新进度
function updateProgress(progress) {
    const progressBar = document.getElementById('progressBar');
    const progressText = document.getElementById('progressText');
    
    progressBar.style.width = progress + '%';
    progressBar.textContent = progress + '%';
    
    if (progress < 30) {
        progressText.textContent = '正在探测存活主机...';
    } else if (progress < 60) {
        progressText.textContent = '正在进行端口扫描...';
    } else if (progress < 90) {
        progressText.textContent = '正在进行漏洞检测...';
    } else if (progress < 100) {
        progressText.textContent = '正在整理结果...';
    }
}

// 添加扫描结果
function addScanResult(result) {
    scanResults.push(result);
    
    // 更新统计
    updateStats();
    
    // 添加到结果列表
    renderResultItem(result);
    
    // 添加日志
    const vulnCount = result.vulnerabilities ? result.vulnerabilities.length : 0;
    if (vulnCount > 0) {
        addLog(`发现 ${vulnCount} 个漏洞在 ${result.host}`, 'warning');
    } else {
        addLog(`主机 ${result.host} 扫描完成，未发现漏洞`, 'success');
    }
}

// 更新统计
function updateStats() {
    const stats = {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
        hosts: scanResults.length
    };
    
    scanResults.forEach(result => {
        if (result.vulnerabilities) {
            result.vulnerabilities.forEach(vuln => {
                const severity = vuln.severity.toLowerCase();
                if (stats.hasOwnProperty(severity)) {
                    stats[severity]++;
                }
            });
        }
    });
    
    document.getElementById('statCritical').textContent = stats.critical;
    document.getElementById('statHigh').textContent = stats.high;
    document.getElementById('statMedium').textContent = stats.medium;
    document.getElementById('statLow').textContent = stats.low;
    document.getElementById('statInfo').textContent = stats.info;
    document.getElementById('statHosts').textContent = stats.hosts;
    
    // 显示统计区域
    document.getElementById('statsSection').style.display = 'flex';
    
    // 更新图表
    updateChart(stats);
}

// 渲染结果项
function renderResultItem(result) {
    const container = document.getElementById('resultsContainer');
    
    // 确定最高风险等级
    let maxSeverity = 'info';
    if (result.vulnerabilities && result.vulnerabilities.length > 0) {
        const severities = result.vulnerabilities.map(v => v.severity.toLowerCase());
        if (severities.includes('critical')) maxSeverity = 'critical';
        else if (severities.includes('high')) maxSeverity = 'high';
        else if (severities.includes('medium')) maxSeverity = 'medium';
        else if (severities.includes('low')) maxSeverity = 'low';
    }
    
    const item = document.createElement('div');
    item.className = `result-item ${maxSeverity} fade-in`;
    
    let vulnHtml = '';
    if (result.vulnerabilities && result.vulnerabilities.length > 0) {
        vulnHtml = `
            <div class="mt-2">
                <strong>漏洞详情:</strong>
                <ul class="list-unstyled mb-0 mt-1">
                    ${result.vulnerabilities.map(v => `
                        <li>
                            <span class="badge bg-${getSeverityColor(v.severity)}">${v.severity.toUpperCase()}</span>
                            ${v.name} ${v.port ? `(端口 ${v.port})` : ''}
                        </li>
                    `).join('')}
                </ul>
            </div>
        `;
    }
    
    let portsHtml = '';
    if (result.ports && result.ports.length > 0) {
        portsHtml = `
            <div class="mt-2">
                <strong>开放端口:</strong>
                <div class="mt-1">
                    ${result.ports.map(p => `
                        <span class="badge bg-secondary me-1">${p.port}/${p.service}</span>
                    `).join('')}
                </div>
            </div>
        `;
    }
    
    item.innerHTML = `
        <div class="d-flex justify-content-between align-items-start">
            <div>
                <h6 class="mb-1"><i class="bi bi-hdd"></i> ${result.host}</h6>
                <span class="badge bg-${result.status === 'alive' ? 'success' : 'secondary'}">${result.status}</span>
            </div>
            <div class="text-end">
                ${result.is_vulnerable ? `
                    <span class="badge bg-danger">存在漏洞</span>
                ` : `
                    <span class="badge bg-success">安全</span>
                `}
            </div>
        </div>
        ${portsHtml}
        ${vulnHtml}
    `;
    
    container.appendChild(item);
    document.getElementById('resultsSection').style.display = 'block';
}

// 获取风险等级颜色
function getSeverityColor(severity) {
    const colors = {
        'critical': 'danger',
        'high': 'warning',
        'medium': 'info',
        'low': 'success',
        'info': 'secondary'
    };
    return colors[severity.toLowerCase()] || 'secondary';
}

// 更新图表
function updateChart(stats) {
    document.getElementById('chartsSection').style.display = 'flex';
    
    const ctx = document.getElementById('vulnChart').getContext('2d');
    
    if (vulnChart) {
        vulnChart.destroy();
    }
    
    vulnChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['严重', '高危', '中危', '低危', '信息'],
            datasets: [{
                data: [stats.critical, stats.high, stats.medium, stats.low, stats.info],
                backgroundColor: [
                    '#dc2626',
                    '#ea580c',
                    '#ca8a04',
                    '#16a34a',
                    '#2563eb'
                ],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        padding: 15,
                        usePointStyle: true
                    }
                }
            }
        }
    });
}

// 扫描完成
function scanCompleted(data) {
    updateProgress(100);
    
    const statusBadge = document.getElementById('scanStatus');
    statusBadge.className = 'status-badge status-completed';
    statusBadge.innerHTML = '<i class="bi bi-check-circle"></i> 已完成';
    
    addLog('扫描任务已完成', 'success');
    
    resetButton();
}

// 扫描失败
function scanFailed(data) {
    const statusBadge = document.getElementById('scanStatus');
    statusBadge.className = 'status-badge status-failed';
    statusBadge.innerHTML = '<i class="bi bi-x-circle"></i> 失败';
    
    addLog(`扫描失败: ${data.error}`, 'error');
    
    resetButton();
}

// 重置按钮
function resetButton() {
    const btn = document.getElementById('startScanBtn');
    btn.disabled = false;
    btn.innerHTML = '<i class="bi bi-play-fill"></i> 开始扫描';
}

// 重置 UI
function resetUI() {
    scanResults = [];
    document.getElementById('resultsContainer').innerHTML = '';
    document.getElementById('progressBar').style.width = '0%';
    document.getElementById('progressBar').textContent = '0%';
    document.getElementById('statsSection').style.display = 'none';
    document.getElementById('chartsSection').style.display = 'none';
    document.getElementById('resultsSection').style.display = 'none';
    document.getElementById('logContainer').innerHTML = '';
    
    if (vulnChart) {
        vulnChart.destroy();
        vulnChart = null;
    }
}

// 添加日志
function addLog(message, type = 'info') {
    const container = document.getElementById('logContainer');
    const time = new Date().toLocaleTimeString();
    
    const colors = {
        'info': '#3b82f6',
        'success': '#10b981',
        'warning': '#f59e0b',
        'error': '#ef4444'
    };
    
    const entry = document.createElement('div');
    entry.className = 'log-entry';
    entry.innerHTML = `
        <span class="log-time">[${time}]</span> 
        <span style="color: ${colors[type] || '#e2e8f0'}">${message}</span>
    `;
    
    container.appendChild(entry);
    container.scrollTop = container.scrollHeight;
}

// 清空日志
function clearLogs() {
    document.getElementById('logContainer').innerHTML = `
        <div class="log-entry">
            <span class="log-time">[系统]</span> 日志已清空
        </div>
    `;
}

// 导出报告
async function exportReport(format) {
    if (!currentTaskId) {
        alert('没有可导出的扫描任务');
        return;
    }
    
    try {
        addLog(`正在导出 ${format.toUpperCase()} 报告...`, 'info');
        
        const response = await fetch(`/api/scan/${currentTaskId}/export?format=${format}`);
        
        if (response.ok) {
            const blob = await response.blob();
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `scan_report_${currentTaskId.substring(0, 8)}.${format}`;
            document.body.appendChild(a);
            a.click();
            window.URL.revokeObjectURL(url);
            document.body.removeChild(a);
            
            addLog(`${format.toUpperCase()} 报告导出成功`, 'success');
        } else {
            throw new Error('导出失败');
        }
    } catch (error) {
        console.error('Error:', error);
        addLog(`导出失败: ${error.message}`, 'error');
    }
}