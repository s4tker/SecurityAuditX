// DELIBERATELY VULNERABLE LAB.
import { BrowserRouter, Route, Routes } from 'react-router-dom';

export function Comment({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

export function Toolbar({ user }) {
  return <nav>{user.isAdmin && <a href="/admin">Admin panel</a>}</nav>;
}

export function login(token) {
  localStorage.setItem('authToken', token);
  const resetCode = Math.random().toString(36).slice(2);
  return resetCode;
}

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Toolbar user={{}} />} />
        <Route path="/admin" element={<div>Admin</div>} />
      </Routes>
    </BrowserRouter>
  );
}
