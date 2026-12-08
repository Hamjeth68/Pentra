/** @type {import('next').NextConfig} */
const nextConfig = {
  // Enable experimental standalone output for better Vercel compatibility
  output: 'standalone',
  
  // Handle API calls during build - make dynamic routes not block static export
  // by using the app router's dynamic rendering
  // eslint { warn } 
};
export default nextConfig;
