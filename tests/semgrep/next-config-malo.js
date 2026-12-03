// next.config con SVG peligroso (CVEs de imágenes de Next 2026)
module.exports = { images: { dangerouslyAllowSVG: true, remotePatterns: [{ hostname: "**" }] } };
