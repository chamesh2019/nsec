import type { DocsThemeConfig } from 'nextra-theme-docs';

const config: DocsThemeConfig = {
  logo: <strong>NullSec</strong>,
  project: {
    link: 'https://github.com/chamesh2019/nsec'
  },
  docsRepositoryBase: 'https://github.com/chamesh2019/nsec/tree/main/docs',
  useNextSeoProps() {
    return {
      titleTemplate: '%s – NullSec Docs'
    };
  },
  sidebar: {
    defaultMenuCollapseLevel: 1,
    toggleButton: true
  },
  toc: {
    backToTop: true
  },
  footer: {
    text: (
      <span>
        Apache-2.0 {new Date().getFullYear()} ©{' '}
        <a href="https://github.com/chamesh2019/nsec" target="_blank" rel="noreferrer">
          NullSec
        </a>
        . Zero-Knowledge Secret Vault.
      </span>
    )
  }
};

export default config;
