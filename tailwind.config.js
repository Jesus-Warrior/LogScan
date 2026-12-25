/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    './src/renderer/src/**/*.{js,ts,jsx,tsx}',
    './src/renderer/index.html'
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        surface: {
          0: '#0e0f18',
          1: '#11121d',
          2: '#191a29',
          3: '#202132',
          4: '#2a2b3d',
        },
        primary: {
          DEFAULT: 'rgb(var(--p-600) / <alpha-value>)',
          50:  '#f5f3ff',
          100: '#ede9fe',
          300: 'rgb(var(--p-400) / <alpha-value>)',
          400: 'rgb(var(--p-400) / <alpha-value>)',
          500: 'rgb(var(--p-500) / <alpha-value>)',
          600: 'rgb(var(--p-600) / <alpha-value>)',
          700: 'rgb(var(--p-700) / <alpha-value>)',
          900: 'rgb(var(--p-900) / <alpha-value>)',
        },
        accent: {
          DEFAULT: '#c6ff00',
          400: '#d9ff36',
          500: '#c6ff00',
          600: '#b5e600',
        },
        success: { DEFAULT: '#22c55e', 400: '#4ade80', 600: '#16a34a' },
        warning: { DEFAULT: '#f59e0b', 400: '#fbbf24', 600: '#d97706' },
        danger:  { DEFAULT: '#ef4444', 400: '#f87171', 600: '#dc2626' },
        muted: '#94a3b8',
      },
      fontFamily: {
        sans: ['-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'Helvetica Neue', 'sans-serif'],
        mono: ['Consolas', 'Cascadia Code', 'Fira Code', 'Menlo', 'Monaco', 'Courier New', 'monospace'],
      },
      animation: {
        'fade-in':    'fadeIn 0.15s ease-out',
        'slide-up':   'slideUp 0.15s ease-out',
        'slide-left': 'slideLeft 0.15s ease-out',
        'spin-slow':  'spin 2s linear infinite',
      },
      keyframes: {
        fadeIn:    { from: { opacity: '0' },                        to: { opacity: '1' } },
        slideUp:   { from: { transform: 'translateY(8px)', opacity: '0' }, to: { transform: 'translateY(0)', opacity: '1' } },
        slideLeft: { from: { transform: 'translateX(-8px)', opacity: '0' }, to: { transform: 'translateX(0)', opacity: '1' } },
      },
      boxShadow: {
        'glow-purple': '0 0 20px rgba(124, 58, 237, 0.3)',
        'glow-cyan':   '0 0 20px rgba(14, 165, 233, 0.3)',
        card: '0 1px 3px rgba(0,0,0,0.4), 0 1px 2px rgba(0,0,0,0.3)',
      },
    },
  },
  plugins: [],
}
