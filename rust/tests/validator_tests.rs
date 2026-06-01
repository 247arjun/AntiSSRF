//! `URIValidator` tests ported from:
//!   * dotnet/FunctionalTests/InDomainTests.cs
//!   * dotnet/FunctionalTests/InAzureStorageDomainTests.cs
//!   * dotnet/FunctionalTests/InAzureKeyVaultDomainTests.cs
//!   * nodejs/tests/UnitTests/InDomain.test.ts
//!   * nodejs/tests/UnitTests/InAzureStorageDomain.test.ts
//!   * nodejs/tests/UnitTests/InAzureKeyVaultDomain.test.ts
//!
//! Every public validator must FAIL CLOSED — never throw, always return `bool`.

use antissrf::validator::{
    in_azure_key_vault_domain, in_azure_storage_domain, in_domain, in_domain_one,
};

// ===========================================================================
// in_domain — null / empty inputs
// ===========================================================================

#[test]
fn in_domain_rejects_null_and_empty() {
    // Empty string ⇒ URL parse error ⇒ false
    assert!(!in_domain_one("", "bing.com"));
    // Empty trusted ⇒ false
    assert!(!in_domain_one("http://bing.com", ""));
    // Empty trusted array ⇒ false
    assert!(!in_domain("http://bing.com", &[]));
    // Both invalid ⇒ false
    assert!(!in_domain_one("", ""));
}

// ===========================================================================
// in_domain — happy paths
// ===========================================================================

#[test]
fn in_domain_accepts_valid_single_domains() {
    let cases = [
        ("http://office.com", "office.com"),
        ("https://office.com", "office.com"),
        ("https://azure.com", ".azure.com"),
        ("https://subdomain.microsoft.com", "microsoft.com"),
        ("https://subdomain.microsoft.com", ".microsoft.com"),
    ];
    for (url, dom) in cases {
        assert!(in_domain_one(url, dom), "expected {url:?} in {dom:?}");
    }
}

#[test]
fn in_domain_accepts_valid_arrays() {
    let cases: &[(&str, &[&str])] = &[
        ("https://subdomain.one.com", &["one.com", ".two.com"]),
        ("http://subdomain.two.com", &["one.com", ".two.com"]),
        ("https://one.com", &["one.com", ".two.com"]),
        ("https://two.net", &["one.com", ".two.net"]),
    ];
    for (url, doms) in cases {
        assert!(in_domain(*url, doms), "expected {url:?} in {doms:?}");
    }
}

// ===========================================================================
// in_domain — dot-boundary failures
// ===========================================================================

#[test]
fn in_domain_rejects_non_matching_single() {
    let cases = [
        ("http://azure.com", "office.com"),
        ("https://office.com", "subdomain.office.com"),
        ("https://azure.com", ".office.com"),
        // Critical: substring without dot boundary must NOT match.
        (
            "https://subdomain.microsoft.com",
            "differentsubdomain.microsoft.com",
        ),
        ("https://evilcontoso.com", "contoso.com"),
        ("https://contoso.com.evil.com", "contoso.com"),
    ];
    for (url, dom) in cases {
        assert!(!in_domain_one(url, dom), "expected {url:?} NOT in {dom:?}");
    }
}

#[test]
fn in_domain_rejects_non_matching_arrays() {
    let cases: &[(&str, &[&str])] = &[
        ("http://azure.com", &["one.com", "office.com"]),
        ("https://office.com", &["subdomain.office.com"]),
        ("https://azure.com", &[".office.com", "two.com"]),
        (
            "https://subdomain.microsoft.com",
            &["differentsubdomain.microsoft.com"],
        ),
    ];
    for (url, doms) in cases {
        assert!(!in_domain(*url, doms));
    }
}

// ===========================================================================
// in_domain — URL component handling (userinfo, port, path, query, fragment, backslash)
// ===========================================================================

#[test]
fn in_domain_handles_url_components() {
    let cases = [
        "http://username@bing.com:/",
        "http://username:password@bing.com",
        "http://bing.com:45",
        "http://bing.com/some/path",
        "http://bing.com#fragment",
        "http://bing.com/?query=hi",
        // The WHATWG URL parser treats `\` like `/` in special schemes.
        "http:/\\bing.com",
        "http:\\/bing.com",
    ];
    for url in cases {
        assert!(
            in_domain_one(url, "bing.com"),
            "{url:?} should match bing.com"
        );
    }
}

#[test]
fn in_domain_rejects_malformed_urls() {
    for url in ["http://bing.com:badPort", "http://:bing.com"] {
        assert!(!in_domain_one(url, "bing.com"), "{url:?} should not parse");
    }
}

// ===========================================================================
// in_domain — Unicode / IDN / punycode
// ===========================================================================

#[test]
fn in_domain_handles_unicode_singles() {
    let cases = [
        // Plain ASCII subdomain still matches when only the leaf is unicode.
        ("http://español.test.net/", "test.net"),
        ("http://español.test.net/", "xn--espaol-zwa.test.net"),
        // The url crate IDNA-normalizes both sides, so 你好 ↔ xn--6qq79v.
        ("http://你好/", "xn--6qq79v"),
        ("http://test.你好/", "你好"),
        ("http://bing.hi.com/", "hi.com"),
        ("http://bing.hı.com/", "hı.com"),
        ("http://bing.hí.com/", "hí.com"),
    ];
    for (url, dom) in cases {
        assert!(in_domain_one(url, dom), "expected {url:?} in {dom:?}");
    }
}

#[test]
fn in_domain_handles_unicode_arrays() {
    let cases: &[(&str, &[&str])] = &[
        ("http://español.test.net/", &["notempty", "test.net"]),
        (
            "http://español.test.net/",
            &["hello", "xn--espaol-zwa.test.net"],
        ),
        ("http://你好/", &["xn--6qq79v", "not_the_domain.com"]),
        ("http://bing.hı.com/", &["hi.com", "hı.com"]),
        ("http://bing.hí.com/", &["hí.com", "notempty"]),
        ("http://test.你好/", &["你好", "bing.com"]),
    ];
    for (url, doms) in cases {
        assert!(in_domain(*url, doms));
    }
}

#[test]
fn in_domain_rejects_invalid_unicode_singles() {
    let cases = [
        // Different homograph characters MUST NOT match.
        ("http://bing.hı.com/", "hi.com"),
        ("http://bing.hí.com/", "hi.com"),
    ];
    for (url, dom) in cases {
        assert!(!in_domain_one(url, dom));
    }
}

#[test]
fn in_domain_rejects_homograph_strings() {
    // `c℁` mixes Latin/special chars; should fail to match azure.net.
    assert!(!in_domain_one("http://evil.c℁.core.azure.net", "azure.net"));
}

// ===========================================================================
// in_domain — mixed case
// ===========================================================================

#[test]
fn in_domain_case_insensitive() {
    let cases = [
        ("hTtP://test.net", "test.net"),
        ("wSS://test.net", "test.net"),
        ("http://HELLO.com", "hello.com"),
        ("http://Hello.你好/", "xn--6qq79v"),
        ("http://español.test.net/", "TeSt.net"),
        ("http://hello.COM", "HELLO.com"),
    ];
    for (url, dom) in cases {
        assert!(in_domain_one(url, dom), "expected {url:?} in {dom:?}");
    }
}

// ===========================================================================
// in_domain — schemes
// ===========================================================================

#[test]
fn in_domain_allowed_schemes() {
    for scheme in ["http", "https", "ws", "wss"] {
        let url = format!("{scheme}://bing.com");
        assert!(
            in_domain_one(url.as_str(), "bing.com"),
            "{scheme} should be allowed"
        );
    }
}

#[test]
fn in_domain_disallowed_schemes() {
    for url in [
        "ftp://bing.com",
        "file://bing.com",
        "gopher://bing.com",
        "mailto:bing.com",
        "data://bing.com",
        "javascript:alert('XSS')",
        "evil.com://bing.com",
    ] {
        assert!(
            !in_domain_one(url, "bing.com"),
            "{url:?} should be rejected"
        );
    }
}

#[test]
fn in_domain_rejects_file_path_strings() {
    for url in [
        "c:\\foo\\bar",
        "file:///filepath",
        "CCCCCCCCCCCCCCCCCCCCCCC:\\\\\\\\\\\\foo\\bar",
        "/foo/bar",
        "//////////////////////////////////////",
        "\\\\.\\a\\a\\a\\",
    ] {
        assert!(
            !in_domain_one(url, "somedomain.com"),
            "{url:?} should be rejected"
        );
    }
}

// ===========================================================================
// in_azure_key_vault_domain
// ===========================================================================

#[test]
fn azure_kv_null_empty_returns_false() {
    assert!(!in_azure_key_vault_domain(""));
}

#[test]
fn azure_kv_accepts_all_clouds() {
    for url in [
        "https://contoso.vault.azure.net/",
        "https://fabrikam42.managedhsm.azure.net",
        "https://corp-hsm.vault.azure.cn",
        "https://devkeys99.managedhsm.azure.cn/",
        "https://govvault1.vault.usgovcloudapi.net",
        "https://securehsm.managedhsm.usgovcloudapi.net/",
    ] {
        assert!(in_azure_key_vault_domain(url), "expected accept: {url}");
    }
}

#[test]
fn azure_kv_accepts_privatelink() {
    for url in [
        "https://contoso.privatelink.vault.azure.net",
        "https://fabrikam42.privatelink.managedhsm.azure.net",
        "https://corp-hsm.privatelink.vault.azure.cn",
        "https://devkeys99.privatelink.managedhsm.azure.cn",
        "https://govvault1.privatelink.vault.usgovcloudapi.net",
        "https://securehsm.privatelink.managedhsm.usgovcloudapi.net",
    ] {
        assert!(in_azure_key_vault_domain(url));
    }
}

#[test]
fn azure_kv_rejects_double_dash_homograph() {
    assert!(!in_azure_key_vault_domain(
        "https://my--vault.vault.azure.net"
    ));
}

#[test]
fn azure_kv_rejects_appended_domain_attacks() {
    for url in [
        "https://contoso.managedhsm.azure.net.evil.com",
        "https://fabrikam.vault.azure.net.attacker.org",
        "https://contoso.vault.azure.netmalicious",
        "https://contoso.vault.azure.cn.fake",
        "https://securehsm.managedhsm.usgovcloudapi.net.phishing",
    ] {
        assert!(!in_azure_key_vault_domain(url), "must reject: {url}");
    }
}

#[test]
fn azure_kv_rejects_typos_and_wrong_structure() {
    for url in [
        "https://corp.vault.azuree.net",
        "https://devkeys.vault.azure.nett",
        "https://contoso.managedhsm.azure.usgovcloudapi.net",
        "https://contoso.azure.vault.net",
        "https://corp.managedhsm.azure.cnn",
        "https://contoso.vaultazure.net",
        "https://contoso.vault.azure",
    ] {
        assert!(!in_azure_key_vault_domain(url), "must reject: {url}");
    }
}

#[test]
fn azure_kv_url_components() {
    for url in [
        "http://accountname.vault.azure.net/some/path",
        "http://accountname.vault.azure.net#fragment",
        "http://accountname.vault.azure.net/?query=hi",
        "http://accountname.vault.azure.net:45",
        "https://username@accountname.vault.azure.net",
        "https://username:password@accountname.vault.azure.net",
        "http:/\\accountname.vault.azure.net",
        "http:\\/accountname.vault.azure.net",
    ] {
        assert!(in_azure_key_vault_domain(url), "must accept: {url}");
    }
    for url in [
        "http://accountname.vault.azure.net:badPort",
        "http://:accountname.vault.azure.net",
    ] {
        assert!(!in_azure_key_vault_domain(url), "must reject: {url}");
    }
}

#[test]
fn azure_kv_rejects_unicode_homographs() {
    for url in [
        "http://ñame.vault.azure.net/",
        "https://contøso.managedhsm.azure.net",
        "https://fabrikäm.vault.azure.cn/",
        "https://corp.vàult.azure.net",
        "https://devkeys.vault.àzure.net",
        "https://contoso.vault.azure.cñ",
        "https://сontoso.vault.usgovcloudapi.net",
        "https://myapp.mànagedhsm.azure.cn",
        "http://evil.c℁.vault.azure.net",
        "https://データ.vault.usgovcloudapi.net",
        "https://файлы.managedhsm.usgovcloudapi.net",
    ] {
        assert!(!in_azure_key_vault_domain(url), "must reject: {url}");
    }
}

#[test]
fn azure_kv_case_insensitive() {
    for url in [
        "http://CONTOSO.vault.azure.net",
        "https://fabrikam42.VAULT.azure.net",
        "https://corp-hsm.vault.AZURE.net",
        "https://DEVKEYS99.managedhsm.azure.cn/",
        "https://govvault1.MANAGEDHSM.azure.cn",
        "https://SECUREHSM.vault.USGOVCLOUDAPI.net",
        "https://contoso.managedhsm.USGOVCLOUDAPI.NET",
        "HTTPS://fabrikam42.vault.azure.net",
        "hTtPs://corp-hsm.managedhsm.azure.net",
        "https://CONTOSO.VAULT.AZURE.NET",
        "HtTpS://devkeys99.vault.azure.cn",
        "https://GovVault1.Vault.Azure.Net",
    ] {
        assert!(in_azure_key_vault_domain(url), "must accept: {url}");
    }
}

#[test]
fn azure_kv_scheme_enforcement() {
    let accept = [
        "http://accountname.vault.azure.net",
        "https://accountname.vault.azure.net",
    ];
    for url in accept {
        assert!(in_azure_key_vault_domain(url));
    }
    let reject = [
        "ws://accountname.vault.azure.net",
        "wss://accountname.vault.azure.net",
        "ftp://accountname.vault.azure.net",
        "file://accountname.vault.azure.net",
        "gopher://accountname.vault.azure.net",
        "mailto:accountname.vault.azure.net",
        "data://accountname.vault.azure.net",
        "javascript:alert('XSS')",
        "evil.com://accountname.vault.azure.net",
    ];
    for url in reject {
        assert!(!in_azure_key_vault_domain(url));
    }
}

// ===========================================================================
// in_azure_storage_domain
// ===========================================================================

#[test]
fn azure_storage_null_empty_returns_false() {
    assert!(!in_azure_storage_domain(""));
}

#[test]
fn azure_storage_accepts_all_services_and_clouds() {
    let urls = [
        // blob
        "https://myapp.blob.core.windows.net",
        "https://secure.blob.storage.azure.net",
        "https://gov-data.blob.core.usgovcloudapi.net",
        "https://china-app.blob.core.chinacloudapi.cn",
        // web
        "https://frontend3.web.core.windows.net",
        "https://internal9.web.storage.azure.net",
        "https://portal456.web.core.usgovcloudapi.net",
        "https://website7.web.core.chinacloudapi.cn",
        // dfs
        "https://data-lake.dfs.core.windows.net",
        "https://private-ep.dfs.storage.azure.net",
        "https://analytics.dfs.core.usgovcloudapi.net",
        "https://bigdata99.dfs.core.chinacloudapi.cn",
        // file
        "https://files123.file.core.windows.net",
        "https://corp-files.file.storage.azure.net",
        "https://docs-gov.file.core.usgovcloudapi.net",
        "https://storage.file.core.chinacloudapi.cn",
        // queue
        "https://queue-svc.queue.core.windows.net",
        "https://company2.queue.storage.azure.net",
        "https://notify123.queue.core.usgovcloudapi.net",
        "https://events-cn.queue.core.chinacloudapi.cn",
        // table
        "https://tables01.table.core.windows.net",
        "https://enterprise.table.storage.azure.net",
        "https://records.table.core.usgovcloudapi.net",
        "https://metadata2.table.core.chinacloudapi.cn",
    ];
    for url in urls {
        assert!(in_azure_storage_domain(url), "must accept: {url}");
    }
}

#[test]
fn azure_storage_accepts_secondary_endpoints() {
    for url in [
        "https://myapp-secondary.blob.storage.azure.net",
        "https://website-secondary.web.core.windows.net",
        "https://files5-secondary.dfs.core.usgovcloudapi.net",
        "https://messages-secondary.queue.core.chinacloudapi.cn",
        "https://corp99-secondary.table.storage.azure.net",
        "https://backup-secondary.file.core.windows.net",
    ] {
        assert!(in_azure_storage_domain(url), "must accept: {url}");
    }
}

#[test]
fn azure_storage_accepts_privatelink() {
    for url in [
        "https://acct.privatelink.blob.storage.azure.net",
        "https://web12.privatelink.web.core.windows.net",
        "https://data.privatelink.dfs.storage.azure.net",
        "https://files99.privatelink.file.core.usgovcloudapi.net",
        "https://queue.privatelink.queue.core.chinacloudapi.cn",
        // The .NET test includes `secondary` + `privatelink` combo.
        "https://tables5-secondary.privatelink.table.storage.azure.net",
    ] {
        assert!(in_azure_storage_domain(url), "must accept: {url}");
    }
}

#[test]
fn azure_storage_accepts_zone_subdomains() {
    for url in [
        "https://contosostaticsite.z22.web.core.windows.net",
        "https://webapp5.z03.web.storage.azure.net",
        "https://frontend.z45.blob.core.usgovcloudapi.net",
        "https://portal99.z01.web.core.chinacloudapi.cn",
        "https://static-site.privatelink.z88.dfs.storage.azure.net",
        "https://demo-secondary.z0.web.core.windows.net",
    ] {
        assert!(in_azure_storage_domain(url), "must accept: {url}");
    }
}

#[test]
fn azure_storage_rejects_double_dash() {
    for url in [
        "https://my--app.blob.core.windows.net",
        "https://data--lake.dfs.storage.azure.net",
        "https://web--site.web.core.usgovcloudapi.net",
    ] {
        assert!(!in_azure_storage_domain(url), "must reject: {url}");
    }
}

#[test]
fn azure_storage_rejects_invalid_or_typo_domains() {
    for url in [
        "https://myapp.blob.core.windwos.net",
        "https://storage.table.core.windoes.net",
        "https://files.dfs.core.chinacloudapi.com",
        "https://queue.queue.stoarge.azure.net",
        "https://myapp.database.core.windows.net",
        "https://storage.cache.storage.azure.net",
        "https://files.storage.core.usgovcloudapi.net",
        "https://myapp.core.blob.windows.net",
        "https://storage.azure.storage.net",
        "https://files.windows.core.net",
        "https://myapp.blob.core.blob.windows.net",
        "https://storage.web.core.windows.net.storage.azure.net",
        "https://myapp.blob.core.windows.net.evil.com",
        "https://storage.table.core.windows.netmalicious",
        "https://files.dfs.storage.azure.net.attacker.org",
        "https://queue.queue.core.chinacloudapi.cnbad",
        "https://secure.web.storage.azure.netphishing",
        "https://corp.file.core.usgovcloudapi.net.fake",
    ] {
        assert!(!in_azure_storage_domain(url), "must reject: {url}");
    }
}

#[test]
fn azure_storage_url_components() {
    for url in [
        "http://accountname.blob.core.windows.net/some/path",
        "http://accountname.blob.core.windows.net#fragment",
        "http://accountname.blob.core.windows.net/?query=hi",
        "http://accountname.blob.core.windows.net:45",
        "https://username@accountname.blob.core.windows.net",
        "https://username:password@accountname.blob.core.windows.net",
        "http:/\\accountname.blob.core.windows.net",
        "http:\\/accountname.blob.core.windows.net",
    ] {
        assert!(in_azure_storage_domain(url), "must accept: {url}");
    }
    for url in [
        "http://accountname.blob.core.windows.net:badPort",
        "http://:accountname.blob.core.windows.net",
    ] {
        assert!(!in_azure_storage_domain(url), "must reject: {url}");
    }
}

#[test]
fn azure_storage_rejects_unicode() {
    for url in [
        "http://ñame.blob.core.windows.net/",
        "http://name.blob.core.wiñdows.net/",
        "http://evil.c℁.blob.core.windows.net",
        "https://tëst.web.storage.azure.net",
        "https://app.blob.core.windöws.net",
        "https://файлы.file.core.chinacloudapi.cn",
        "https://データ.dfs.core.usgovcloudapi.net",
        "https://myapp.bløb.core.windows.net",
    ] {
        assert!(!in_azure_storage_domain(url), "must reject: {url}");
    }
}

#[test]
fn azure_storage_case_insensitive() {
    for url in [
        "http://ACCOUNTNAME.blob.core.windows.net",
        "http://accountname.BLOB.core.windows.net",
        "http://ACCOUNTNAME.BLOB.CORE.WINDOWS.NET",
        "hTtP://test.blob.core.windows.net/",
        "HTTPS://myapp.WEB.storage.azure.net",
        "https://DATA.dfs.STORAGE.AZURE.NET",
        "HtTpS://files.FILE.core.usgovcloudapi.net",
        "http://QUEUE.queue.CORE.chinacloudapi.cn",
        "https://TABLES.table.core.WINDOWS.net",
    ] {
        assert!(in_azure_storage_domain(url), "must accept: {url}");
    }
}

#[test]
fn azure_storage_scheme_enforcement() {
    let accept = [
        "http://accountname.blob.core.windows.net",
        "https://accountname.blob.core.windows.net",
    ];
    for url in accept {
        assert!(in_azure_storage_domain(url));
    }
    let reject = [
        "ws://accountname.blob.core.windows.net",
        "wss://accountname.blob.core.windows.net",
        "ftp://accountname.blob.core.windows.net",
        "file://accountname.blob.core.windows.net",
        "gopher://accountname.blob.core.windows.net",
        "mailto:accountname.blob.core.windows.net",
        "data://accountname.blob.core.windows.net",
        "javascript:alert('XSS')",
        "evil.com://accountname.blob.core.windows.net",
    ];
    for url in reject {
        assert!(!in_azure_storage_domain(url));
    }
}
