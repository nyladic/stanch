module.exports = { basePath: '/app', i18n: { locales: ['en','fr'], defaultLocale: 'en' },
 async rewrites(){ return [{ source: '/old/:path*', destination: '/new/:path*' }]; },
 async redirects(){ return [{ source: '/legacy', destination: '/', permanent: true }]; } };
