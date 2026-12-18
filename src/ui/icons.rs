//! Crisp 16×16 custom SVG vector icons for PKI certificates, keys, chains, ASN.1 trees, and actions.

use rune::Icon;

pub static SHIELD_CHECK: Icon = Icon {
    name: "pem-shield-check",
    view: 16.0,
    body: r#"<path d="M8 1.75L13.25 3.75V7.75C13.25 11.15 10.95 13.55 8 14.5C5.05 13.55 2.75 11.15 2.75 7.75V3.75L8 1.75Z" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round" fill="none"/><path d="M5.6 8.1L7.25 9.75L10.6 6.35" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub static SHIELD_ALERT: Icon = Icon {
    name: "pem-shield-alert",
    view: 16.0,
    body: r#"<path d="M8 1.75L13.25 3.75V7.75C13.25 11.15 10.95 13.55 8 14.5C5.05 13.55 2.75 11.15 2.75 7.75V3.75L8 1.75Z" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round" fill="none"/><path d="M8 5.2V8.6" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/><circle cx="8" cy="10.9" r="0.85" fill="currentColor"/>"#,
};

pub static CERT_BADGE: Icon = Icon {
    name: "pem-cert-badge",
    view: 16.0,
    body: r#"<rect x="2.25" y="2.5" width="11.5" height="9" rx="1.6" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M4.75 5.75H9.25M4.75 8.25H7.75" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/><circle cx="10.75" cy="9.25" r="1.9" stroke="currentColor" stroke-width="1.2" fill="none"/><path d="M9.8 11L9.4 13.8L10.75 13L12.1 13.8L11.7 11" stroke="currentColor" stroke-width="1.15" stroke-linejoin="round" fill="none"/>"#,
};

pub static KEY: Icon = Icon {
    name: "pem-key",
    view: 16.0,
    body: r#"<circle cx="5.5" cy="10.25" r="3" stroke="currentColor" stroke-width="1.3" fill="none"/><path d="M7.75 8L13.25 2.5M11.25 4.5L13.25 6.5M9.5 6.25L11.2 7.95" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

pub static LOCK: Icon = Icon {
    name: "pem-lock",
    view: 16.0,
    body: r#"<rect x="3.25" y="7.25" width="9.5" height="6.5" rx="1.5" stroke="currentColor" stroke-width="1.3" fill="none"/><path d="M5.25 7.25V5.25C5.25 3.73 6.48 2.5 8 2.5C9.52 2.5 10.75 3.73 10.75 5.25V7.25" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" fill="none"/><circle cx="8" cy="10.5" r="0.95" fill="currentColor"/>"#,
};

pub static FILE_CODE: Icon = Icon {
    name: "pem-file-code",
    view: 16.0,
    body: r#"<path d="M4 2.25H9.5L12.5 5.25V13.75H4V2.25Z" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round" fill="none"/><path d="M9.5 2.25V5.25H12.5" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round" fill="none"/><path d="M6.2 8.75L5 10L6.2 11.25M9.8 8.75L11 10L9.8 11.25" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub static CHAIN_LINK: Icon = Icon {
    name: "pem-chain-link",
    view: 16.0,
    body: r#"<path d="M6.6 9.4L9.4 6.6M5.2 11.4L4.6 12C3.5 13.1 1.7 11.3 2.8 10.2L4.6 8.4C5.4 7.6 6.7 7.6 7.5 8.4M10.8 4.6L11.4 4C12.5 2.9 14.3 4.7 13.2 5.8L11.4 7.6C10.6 8.4 9.3 8.4 8.5 7.6" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" fill="none"/>"#,
};

pub static TREE_NODE: Icon = Icon {
    name: "pem-tree",
    view: 16.0,
    body: r#"<rect x="2.25" y="2.25" width="4" height="3" rx="0.7" stroke="currentColor" stroke-width="1.2" fill="none"/><rect x="9.75" y="6.5" width="4" height="3" rx="0.7" stroke="currentColor" stroke-width="1.2" fill="none"/><rect x="9.75" y="11" width="4" height="3" rx="0.7" stroke="currentColor" stroke-width="1.2" fill="none"/><path d="M4.25 5.25V12.5H9.75M4.25 8H9.75" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub static BINARY_HEX: Icon = Icon {
    name: "pem-hex",
    view: 16.0,
    body: r#"<rect x="2.25" y="2.75" width="11.5" height="10.5" rx="1.6" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M5 6.2H7.2M5 9.8H7.2M9.2 6.2H11.2M9.2 9.8H11.2" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>"#,
};

pub static FOLDER_OPEN: Icon = Icon {
    name: "pem-folder-open",
    view: 16.0,
    body: r#"<path d="M2.25 4.25C2.25 3.56 2.81 3 3.5 3H6.2L7.5 4.5H12.5C13.19 4.5 13.75 5.06 13.75 5.75V11.75C13.75 12.44 13.19 13 12.5 13H3.5C2.81 13 2.25 12.44 2.25 11.75V4.25Z" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round" fill="none"/>"#,
};

pub static DOWNLOAD: Icon = Icon {
    name: "pem-download",
    view: 16.0,
    body: r#"<path d="M8 2.5V10M8 10L5.25 7.25M8 10L10.75 7.25M3 12.75H13" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub static COPY: Icon = Icon {
    name: "pem-copy",
    view: 16.0,
    body: r#"<rect x="5.5" y="5.5" width="7.75" height="7.75" rx="1.4" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M10.5 5.5V4C10.5 3.31 9.94 2.75 9.25 2.75H4C3.31 2.75 2.75 3.31 2.75 4V9.25C2.75 9.94 3.31 10.5 4 10.5H5.5" stroke="currentColor" stroke-width="1.25" fill="none"/>"#,
};

pub static SUN: Icon = Icon {
    name: "pem-sun",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="2.75" stroke="currentColor" stroke-width="1.25" fill="none"/><path d="M8 2V3.25M8 12.75V14M2 8H3.25M12.75 8H14M3.75 3.75L4.65 4.65M11.35 11.35L12.25 12.25M12.25 3.75L11.35 4.65M4.65 11.35L3.75 12.25" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/>"#,
};

pub static MOON: Icon = Icon {
    name: "pem-moon",
    view: 16.0,
    body: r#"<path d="M12.6 9.9A4.8 4.8 0 0 1 6.1 3.4A5.1 5.1 0 1 0 12.6 9.9Z" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round" fill="none"/>"#,
};

pub static SPARKLES: Icon = Icon {
    name: "pem-sparkles",
    view: 16.0,
    body: r#"<path d="M8 2L9.3 6.2L13.5 7.5L9.3 8.8L8 13L6.7 8.8L2.5 7.5L6.7 6.2L8 2Z" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round" fill="none"/>"#,
};

pub static SORT_ARROWS: Icon = Icon {
    name: "pem-sort",
    view: 16.0,
    body: r#"<path d="M5.25 3V13M5.25 13L3 10.75M5.25 13L7.5 10.75M10.75 13V3M10.75 3L8.5 5.25M10.75 3L13 5.25" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub static EYE: Icon = Icon {
    name: "pem-eye",
    view: 16.0,
    body: r#"<path d="M1.75 8C3.1 5.2 5.3 3.75 8 3.75C10.7 3.75 12.9 5.2 14.25 8C12.9 10.8 10.7 12.25 8 12.25C5.3 12.25 3.1 10.8 1.75 8Z" stroke="currentColor" stroke-width="1.25" fill="none"/><circle cx="8" cy="8" r="1.75" stroke="currentColor" stroke-width="1.25" fill="none"/>"#,
};

pub static EYE_OFF: Icon = Icon {
    name: "pem-eye-off",
    view: 16.0,
    body: r#"<path d="M2.25 2.25L13.75 13.75M6.6 6.6A1.75 1.75 0 0 0 9.4 9.4M4.3 4.8C3.15 5.6 2.3 6.7 1.75 8C3.1 10.8 5.3 12.25 8 12.25C9.25 12.25 10.4 11.9 11.4 11.3M6.9 3.85C7.25 3.78 7.62 3.75 8 3.75C10.7 3.75 12.9 5.2 14.25 8C13.85 8.85 13.3 9.6 12.65 10.25" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub static CHEVRON_DOWN: Icon = Icon {
    name: "pem-chev-down",
    view: 16.0,
    body: r#"<path d="M4.5 6.25L8 9.75L11.5 6.25" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub static CHEVRON_RIGHT: Icon = Icon {
    name: "pem-chev-right",
    view: 16.0,
    body: r#"<path d="M6.25 4.5L9.75 8L6.25 11.5" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub static REFRESH: Icon = Icon {
    name: "pem-refresh",
    view: 16.0,
    body: r#"<path d="M13.25 8A5.25 5.25 0 1 1 11.6 4.15M13.25 2.75V5.5H10.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
