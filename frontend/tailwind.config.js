/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        wolf: {
          950: "#0a0e14",
          900: "#0f141b",
          850: "#131a23",
          800: "#1a2230",
          700: "#243040",
          600: "#33435a",
          500: "#5b7191",
          400: "#8ba0bd",
          300: "#b6c6db",
        },
        accent: {
          DEFAULT: "#38bdf8",
          dim: "#0ea5e9",
        },
      },
      fontFamily: {
        mono: ["ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
    },
  },
  plugins: [],
};
