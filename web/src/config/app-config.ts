import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Sigen DAST",
  version: packageJson.version,
  copyright: `© ${currentYear}, Sigen DAST.`,
  meta: {
    title: "Sigen DAST — 动态应用安全测试平台",
    description: "Sigen DAST 动态应用安全测试与漏洞验证平台",
  },
};
