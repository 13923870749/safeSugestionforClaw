/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  output: 'standalone', // 支持 Electron 打包
  experimental: {
    // 优化打包大小
    optimizePackageImports: ['lucide-react'],
  },
}

export default nextConfig
