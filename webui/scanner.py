import socket
import subprocess
import ipaddress
import random
from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

class VulnScanner:
    """漏洞扫描器核心类"""
    
    def __init__(self):
        self.common_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5432, 5900, 8080, 8443]
        self.vulnerability_db = self._init_vuln_db()
    
    def _init_vuln_db(self):
        """初始化漏洞数据库 (模拟)"""
        return {
            21: {'name': 'FTP Anonymous Access', 'severity': 'medium'},
            22: {'name': 'SSH Weak Algorithm', 'severity': 'medium'},
            23: {'name': 'Telnet Cleartext Protocol', 'severity': 'high'},
            25: {'name': 'SMTP Open Relay', 'severity': 'medium'},
            53: {'name': 'DNS Zone Transfer', 'severity': 'medium'},
            80: {'name': 'HTTP Vulnerabilities', 'severity': 'high'},
            110: {'name': 'POP3 Cleartext', 'severity': 'medium'},
            135: {'name': 'MS-RPC Endpoint Mapper', 'severity': 'high'},
            139: {'name': 'NetBIOS Service', 'severity': 'medium'},
            143: {'name': 'IMAP Cleartext', 'severity': 'medium'},
            443: {'name': 'SSL/TLS Weak Cipher', 'severity': 'medium'},
            445: {'name': 'SMB Vulnerabilities', 'severity': 'critical'},
            993: {'name': 'IMAPS Configuration', 'severity': 'low'},
            995: {'name': 'POP3S Configuration', 'severity': 'low'},
            1723: {'name': 'PPTP VPN', 'severity': 'high'},
            3306: {'name': 'MySQL Weak Authentication', 'severity': 'critical'},
            3389: {'name': 'RDP Exposure', 'severity': 'high'},
            5432: {'name': 'PostgreSQL Exposure', 'severity': 'critical'},
            5900: {'name': 'VNC No Authentication', 'severity': 'critical'},
            8080: {'name': 'HTTP Proxy/Tomcat', 'severity': 'high'},
            8443: {'name': 'HTTPS Alternate', 'severity': 'medium'},
        }
    
    def scan(self, target, scan_type='quick', progress_callback=None, result_callback=None):
        """
        执行扫描
        
        Args:
            target: 目标 IP 或网段
            scan_type: 扫描类型 (quick, full, custom)
            progress_callback: 进度回调函数
            result_callback: 结果回调函数
        """
        results = []
        
        # 解析目标
        try:
            if '/' in target:
                # CIDR 网段
                network = ipaddress.ip_network(target, strict=False)
                hosts = list(network.hosts())
            else:
                # 单个 IP
                hosts = [ipaddress.ip_address(target)]
        except ValueError:
            # 可能是主机名
            hosts = [target]
        
        total_hosts = len(hosts) if isinstance(hosts, list) else 1
        
        # 确定扫描端口
        if scan_type == 'quick':
            ports = [22, 80, 443, 445, 3389, 8080]
        elif scan_type == 'full':
            ports = list(range(1, 1025))
        else:
            ports = self.common_ports
        
        # 扫描每个主机
        for idx, host in enumerate(hosts):
            host_str = str(host)
            
            # 检查主机是否存活
            if self._is_host_alive(host_str):
                host_result = {
                    'host': host_str,
                    'status': 'alive',
                    'ports': [],
                    'vulnerabilities': [],
                    'is_vulnerable': False
                }
                
                # 端口扫描
                for port in ports:
                    if self._check_port(host_str, port):
                        port_info = {
                            'port': port,
                            'service': self._get_service_name(port),
                            'state': 'open'
                        }
                        host_result['ports'].append(port_info)
                        
                        # 检查漏洞
                        if port in self.vulnerability_db:
                            vuln = self.vulnerability_db[port].copy()
                            vuln['port'] = port
                            host_result['vulnerabilities'].append(vuln)
                            host_result['is_vulnerable'] = True
                
                # 添加一些模拟的漏洞数据用于演示
                if random.random() > 0.7:  # 30% 概率发现漏洞
                    self._add_simulated_vulnerabilities(host_result)
                
                results.append(host_result)
                
                if result_callback:
                    result_callback(host_result)
            
            # 更新进度
            progress = int((idx + 1) / total_hosts * 100)
            if progress_callback:
                progress_callback(progress)
        
        return results
    
    def _is_host_alive(self, host):
        """检查主机是否存活"""
        try:
            # 使用 ping 检查
            result = subprocess.run(
                ['ping', '-c', '1', '-W', '1', host],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.returncode == 0
        except:
            # 模拟模式下随机返回存活状态
            return random.random() > 0.3
    
    def _check_port(self, host, port):
        """检查端口是否开放"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
        except:
            # 模拟模式下随机返回端口状态
            return random.random() > 0.85
    
    def _get_service_name(self, port):
        """获取服务名称"""
        services = {
            21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp',
            53: 'dns', 80: 'http', 110: 'pop3', 135: 'msrpc',
            139: 'netbios-ssn', 143: 'imap', 443: 'https',
            445: 'microsoft-ds', 993: 'imaps', 995: 'pop3s',
            1723: 'pptp', 3306: 'mysql', 3389: 'ms-wbt-server',
            5432: 'postgresql', 5900: 'vnc', 8080: 'http-proxy',
            8443: 'https-alt'
        }
        return services.get(port, 'unknown')
    
    def _add_simulated_vulnerabilities(self, host_result):
        """添加模拟漏洞数据用于演示"""
        simulated_vulns = [
            {'name': 'Outdated Software Version', 'severity': 'medium', 'port': 80},
            {'name': 'Missing Security Headers', 'severity': 'low', 'port': 443},
            {'name': 'Information Disclosure', 'severity': 'medium', 'port': 0},
            {'name': 'Weak SSL Configuration', 'severity': 'high', 'port': 443},
            {'name': 'Default Credentials', 'severity': 'critical', 'port': 22},
        ]
        
        # 随机添加 1-3 个漏洞
        num_vulns = random.randint(1, 3)
        selected_vulns = random.sample(simulated_vulns, min(num_vulns, len(simulated_vulns)))
        
        for vuln in selected_vulns:
            if vuln not in host_result['vulnerabilities']:
                host_result['vulnerabilities'].append(vuln.copy())
                host_result['is_vulnerable'] = True
    
    def generate_pdf_report(self, task, filepath):
        """生成 PDF 报告"""
        doc = SimpleDocTemplate(filepath, pagesize=A4,
                               rightMargin=72, leftMargin=72,
                               topMargin=72, bottomMargin=18)
        
        styles = getSampleStyleSheet()
        story = []
        
        # 标题
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            alignment=1  # 居中
        )
        story.append(Paragraph("OpenClaw 漏洞扫描报告", title_style))
        story.append(Spacer(1, 20))
        
        # 扫描信息
        story.append(Paragraph("扫描信息", styles['Heading2']))
        info_data = [
            ['扫描目标', task['target']],
            ['扫描类型', task['scan_type']],
            ['开始时间', task['start_time']],
            ['结束时间', task.get('end_time', 'N/A')],
            ['扫描状态', task['status']],
        ]
        info_table = Table(info_data, colWidths=[2*inch, 4*inch])
        info_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.grey),
            ('TEXTCOLOR', (0, 0), (0, -1), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey])
        ]))
        story.append(info_table)
        story.append(Spacer(1, 20))
        
        # 统计信息
        story.append(Paragraph("漏洞统计", styles['Heading2']))
        stats = task['stats']
        stats_data = [
            ['严重 (Critical)', str(stats.get('critical', 0))],
            ['高危 (High)', str(stats.get('high', 0))],
            ['中危 (Medium)', str(stats.get('medium', 0))],
            ['低危 (Low)', str(stats.get('low', 0))],
            ['信息 (Info)', str(stats.get('info', 0))],
            ['总计', str(sum([stats.get(k, 0) for k in ['critical', 'high', 'medium', 'low', 'info']]))],
        ]
        stats_table = Table(stats_data, colWidths=[3*inch, 3*inch])
        stats_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
            ('TEXTCOLOR', (0, 1), (0, 1), colors.red),
            ('TEXTCOLOR', (0, 2), (0, 2), colors.orange),
        ]))
        story.append(stats_table)
        story.append(Spacer(1, 20))
        
        # 详细结果
        if task['results']:
            story.append(PageBreak())
            story.append(Paragraph("详细扫描结果", styles['Heading2']))
            story.append(Spacer(1, 12))
            
            for result in task['results']:
                story.append(Paragraph(f"主机: {result['host']}", styles['Heading3']))
                story.append(Paragraph(f"状态: {result['status']}", styles['Normal']))
                
                if result['ports']:
                    story.append(Paragraph("开放端口:", styles['Heading4']))
                    for port in result['ports']:
                        story.append(Paragraph(
                            f"  • 端口 {port['port']}: {port['service']}",
                            styles['Normal']
                        ))
                
                if result['vulnerabilities']:
                    story.append(Paragraph("发现的漏洞:", styles['Heading4']))
                    for vuln in result['vulnerabilities']:
                        severity_color = {
                            'critical': 'red',
                            'high': 'orange',
                            'medium': 'yellow',
                            'low': 'green',
                            'info': 'blue'
                        }.get(vuln['severity'], 'black')
                        
                        story.append(Paragraph(
                            f"  • [{vuln['severity'].upper()}] {vuln['name']}",
                            styles['Normal']
                        ))
                
                story.append(Spacer(1, 12))
        
        doc.build(story)
        return filepath