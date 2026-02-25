# OpenClaw Vulnerability Scanner Web UI

一个基于 Flask 的漏洞扫描器 Web 界面，支持目标 IP/网段扫描、进度显示、风险可视化和报告导出功能。

## 功能特性

- 🎯 **目标扫描**: 支持输入单个 IP 或网段 (CIDR) 进行扫描
- 📊 **进度显示**: 实时显示扫描进度和状态
- 🎨 **风险可视化**: 使用图表展示漏洞风险等级分布
- 📄 **报告导出**: 支持导出 JSON 和 PDF 格式的扫描报告
- 🔔 **实时通知**: 扫描完成时自动提醒

## 项目结构

```
webui/
├── app.py              # Flask 应用主文件
├── scanner.py          # 漏洞扫描核心逻辑
├── requirements.txt    # Python 依赖
├── static/
│   ├── css/
│   │   └── style.css   # 样式文件
│   └── js/
│       └── app.js      # 前端 JavaScript
└── templates/
    └── index.html      # 主页面模板
```

## 安装和运行

### 1. 安装依赖

```bash
cd /root/.openclaw/workspace/openclaw-vuln-scanner/webui
pip install -r requirements.txt
```

### 2. 运行应用

```bash
python app.py
```

应用将在 http://0.0.0.0:5000 启动。

### 3. 访问 Web UI

在浏览器中打开 http://localhost:5000

## 使用方法

1. 在输入框中输入目标 IP 或网段 (例如: `192.168.1.1` 或 `192.168.1.0/24`)
2. 点击"开始扫描"按钮
3. 等待扫描完成，查看进度条和结果
4. 点击"导出报告"按钮下载扫描报告

## 技术栈

- **后端**: Flask, Flask-SocketIO
- **前端**: HTML5, JavaScript, Chart.js
- **样式**: Bootstrap 5
- **报告生成**: ReportLab (PDF)

## 注意事项

- 本扫描器仅用于授权的安全测试
- 扫描前请确保已获得目标系统的合法授权
- 部分功能使用模拟数据演示，实际使用时需要接入真实的扫描引擎
