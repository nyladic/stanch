import Link from 'next/link';
export default function H(){ return <><Link href="/about">a</Link><Link href="/posts/42">p</Link><Link href="/docs/a/b/c">d</Link><a href="https://example.com/nope">e</a><a href="mailto:a@b.c">m</a><a href="#top">t</a><Link href={`/posts/${id}`}>dyn</Link><a href="/logo.png">img</a><Link href="/">home</Link><a href="/api/health">api</a><a href="/blog">b</a></>; }
