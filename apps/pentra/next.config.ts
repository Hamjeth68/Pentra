import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  /* config options here */
  // Better Vercel compatibility
  output: 'standalone',
  
  // Experiments for app router stability
  experimental: {
    appDir: true,
    outputFileTracing: true,
  },
  
  // Enable static sitemap generation
  // headers: async () => {
  //   return [
  //     {
  //       source: '/:all*',
  //       headers: [
  //         { key: 'X-Frame-Options', value: 'SAMEORIGIN' },
  //         { key: 'X-Content-Type-Options', value: 'nosniff' },
  //       ],
  //     },
  //   ],
};
export default nextConfig;
