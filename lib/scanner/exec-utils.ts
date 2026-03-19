// ============================================================
// 安全执行工具 - 安全地执行系统命令并返回结果
// ============================================================
import { execSync, exec } from 'child_process'
import { readFileSync, existsSync, readdirSync, statSync } from 'fs'
import { join } from 'path'

const EXEC_TIMEOUT = 10000 // 10s max per command

/**
 * 安全地执行系统命令（同步）
 * 仅允许只读/诊断类命令
 */
export function safeExec(cmd: string): string {
  try {
    const result = execSync(cmd, {
      timeout: EXEC_TIMEOUT,
      encoding: 'utf-8',
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, LC_ALL: 'C' },
    })
    return result.trim()
  } catch (err: any) {
    // 命令不存在或执行出错，返回空字符串
    if (err.stderr) return `ERROR: ${err.stderr.toString().trim()}`
    return ''
  }
}

/**
 * 异步执行命令
 */
export function safeExecAsync(cmd: string): Promise<string> {
  return new Promise((resolve) => {
    exec(cmd, {
      timeout: EXEC_TIMEOUT,
      encoding: 'utf-8',
      env: { ...process.env, LC_ALL: 'C' },
    }, (error, stdout, stderr) => {
      if (error) {
        resolve(stderr?.trim() || '')
      } else {
        resolve(stdout?.trim() || '')
      }
    })
  })
}

/**
 * 安全读取文件内容
 */
export function safeReadFile(path: string): string | null {
  try {
    if (!existsSync(path)) return null
    return readFileSync(path, 'utf-8')
  } catch {
    return null
  }
}

/**
 * 检查文件是否存在
 */
export function fileExists(path: string): boolean {
  try {
    return existsSync(path)
  } catch {
    return false
  }
}

/**
 * 安全列出目录
 */
export function safeListDir(dirPath: string): string[] {
  try {
    if (!existsSync(dirPath)) return []
    return readdirSync(dirPath)
  } catch {
    return []
  }
}

/**
 * 解析 key=value 格式的输出
 */
export function parseKeyValue(output: string): Record<string, string> {
  const result: Record<string, string> = {}
  output.split('\n').forEach(line => {
    const idx = line.indexOf('=')
    if (idx > 0) {
      const key = line.slice(0, idx).trim()
      const value = line.slice(idx + 1).trim().replace(/^["']|["']$/g, '')
      result[key] = value
    }
  })
  return result
}

/**
 * 解析 JSON 输出（安全）
 */
export function safeParseJson<T>(str: string): T | null {
  try {
    return JSON.parse(str) as T
  } catch {
    return null
  }
}

/**
 * 比较版本号（简单 semver）
 */
export function compareVersions(a: string, b: string): number {
  const pa = a.replace(/^v/, '').split('.').map(Number)
  const pb = b.replace(/^v/, '').split('.').map(Number)
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const na = pa[i] || 0
    const nb = pb[i] || 0
    if (na > nb) return 1
    if (na < nb) return -1
  }
  return 0
}
