'use client';
import { useEffect } from 'react';
export default function Panel(){
  useEffect(()=>{ const role = localStorage.getItem('role'); if (role !== 'admin') window.location.href='/'; fetch('/api/things'); },[]);
  return null;
}
