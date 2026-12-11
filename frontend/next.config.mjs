/** @type {import('next').NextConfig} */
const nextConfig = {
  // `NEXT_OUTPUT=standalone` is used by the Docker image; Vercel needs no special output mode.
  output: process.env.NEXT_OUTPUT === "standalone" ? "standalone" : undefined,
  poweredByHeader: false,
};
export default nextConfig;
