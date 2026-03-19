import { NextResponse } from 'next/server'
import { runFullScan } from '@/lib/scanner'

export const dynamic = 'force-dynamic'
export const maxDuration = 60

export async function GET() {
  try {
    const result = await runFullScan()
    return NextResponse.json(result)
  } catch (error: any) {
    return NextResponse.json(
      { error: '扫描失败', message: error.message },
      { status: 500 }
    )
  }
}

export async function POST() {
  try {
    const result = await runFullScan()
    return NextResponse.json(result)
  } catch (error: any) {
    return NextResponse.json(
      { error: '扫描失败', message: error.message },
      { status: 500 }
    )
  }
}
