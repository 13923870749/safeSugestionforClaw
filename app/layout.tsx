import type { Metadata } from 'next'
import { Inter } from 'next/font/google'
import './globals.css'

const inter = Inter({ subsets: ['latin'] })

export const metadata: Metadata = {
  title: 'OpenClaw 安全风险检测系统 | 全维度智能体安全防护',
  description: '全维度检测 OpenClaw 部署安全风险，覆盖漏洞扫描、配置审计、供应链分析、威胁情报，提供专业安全改进建议。',
}

export default function RootLayout({
  children,
}: {
  children: React.ReactNode
}) {
  return (
    <html lang="zh-CN" className="dark">
      <body className={inter.className}>{children}</body>
    </html>
  )
}
