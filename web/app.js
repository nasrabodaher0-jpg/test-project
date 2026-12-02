"use strict";

(() => {
  const config = window.VULN_APP_CONFIG || { apiBase: "" };
  const state = {
    language: "ar",
    currentView: "dashboard",
    page: 1,
    total: 0,
    results: [],
  };
  const pageSize = 20;
  const labels = {
    ar: {
      workspace: "مساحة العمل", dashboard: "لوحة المعلومات", archive: "أرشيف الثغرات",
      technologies: "التقنيات", analytics: "التحليلات", sources: "المصادر",
      system: "حالة النظام", publicArchive: "أرشيف عام للبحث", about: "حول المنصة",
      platform: "منصة استخبارات الثغرات", connecting: "جارٍ الاتصال", refresh: "تحديث",
      overview: "نظرة عامة · معلومات منشورة علناً", dashboardIntro: "ملخص حيّ للأرشيف ومؤشرات المصادر المتصلة.",
      distribution: "التوزيع", severityDistribution: "السجلات حسب الخطورة",
      intelligenceSources: "مصادر الاستخبارات", sourceActivity: "نشاط المصادر",
      latestRecords: "أحدث السجلات", recentlyUpdated: "أضيفت أو حُدثت مؤخراً",
      browseArchive: "تصفح الأرشيف ←", searchAndFilter: "بحث وتصفية",
      archiveIntro: "ابحث في السجلات الموثقة حسب المصدر والنوع والتقنية.",
      search: "بحث", searchPlaceholder: "CVE أو كلمات مفتاحية",
      technologyPlaceholder: "التقنية (مثلاً WordPress)", allSources: "كل المصادر",
      allSeverities: "كل مستويات الخطورة", allTypes: "كل الأنواع",
      previous: "السابق", next: "التالي", exportPage: "تصدير الصفحة",
      record: "السجل", source: "المصدر", type: "النوع", severity: "الخطورة",
      published: "تاريخ النشر", technology: "التقنية", searchToBegin: "ابدأ البحث لاستعراض السجلات.",
      ecosystem: "النظام التقني", techIntro: "التقنيات المستخرجة من النصوص والبيانات الصريحة للمصادر.",
      trends: "اتجاهات الأرشيف", analyticsIntro: "أرقام مجمعة من قاعدة البيانات، وليست قياساً لاستغلال فعلي.",
      interpretation: "التفسير", indicators: "مؤشرات مستقلة",
      indicatorNote: "CVSS يصف شدة الثغرة، EPSS يقدّر احتمالية الاستغلال، وCISA KEV يدل على إدراجها في كتالوج الثغرات المستغلة المعروفة. لا تُدمج هذه المؤشرات في درجة واحدة.",
      provenance: "المنشأ والتحديث", sourcesIntro: "حالة أحدث عملية جمع لكل مصدر.",
      operations: "التشغيل", systemIntro: "فحوصات الصحة والجاهزية وحالة عمليات الجمع.",
      ingestionHistory: "سجل الجمع", latestRuns: "آخر عمليات المصدر",
      aboutTitle: "أرشيف بحثي للمعلومات المنشورة",
      disclaimer: "هذه المنصة أرشيف تعليمي وبحثي لمعلومات الثغرات الأمنية المفصح عنها علناً. لا توفر المنصة أدوات فحص أو استغلال أو تعليمات للاعتداء على الأنظمة.",
      metricDisclaimer: "وجود قالب Nuclei لا يعني وجود ثغرة مؤكدة في خادم فعلي. كما أن EPSS تقدير احتمالي وليس دليلاً على وقوع استغلال.",
      publicDataOnly: "بيانات عامة فقط · لا فحص ولا استغلال", recordDetails: "تفاصيل السجل",
      totalRecords: "إجمالي السجلات", newThisWeek: "أضيفت هذا الأسبوع", cveRecords: "سجلات CVE",
      recordsInArchive: "في قاعدة البيانات", firstSeenWeek: "مرصودة أول مرة خلال ٧ أيام",
      indexedCves: "سجلات CVE مفهرسة", catalogRecords: "من كتالوج CISA",
      apiHealth: "صحة الواجهة", databaseReady: "جاهزية قاعدة البيانات",
      healthz: "فحص خدمة API", readyz: "اتصال قاعدة البيانات",
      sourcesProcessed: "مصادر تمت معالجتها",
      databaseOnline: "متصلة", databaseOffline: "غير جاهزة",
      kevRecords: "مدرجة في CISA KEV", nucleiTemplates: "قوالب Nuclei",
      publicDisclosures: "إفصاحات عامة", severityCritical: "حرجة", severityHigh: "عالية",
      severityMedium: "متوسطة", severityLow: "منخفضة", severityInfo: "معلوماتية",
      severityUnknown: "غير محددة", noSources: "لا توجد عمليات جمع مسجلة.",
      noRecords: "لا توجد نتائج مطابقة.", noTechnologies: "لا توجد تقنيات في الأرشيف.",
      noRecent: "لا توجد سجلات لعرضها.", loadingFailed: "تعذر تحميل البيانات.",
      apiMissing: "عنوان API غير مضبوط. حدّث web/config.js للنشر.",
      apiOnline: "واجهة API متاحة", apiOffline: "واجهة API غير متاحة",
      apiWarning: "الواجهة متاحة، قاعدة البيانات غير جاهزة",
      countLabel: "نتيجة", pageOf: "صفحة {page} من {pages}",
      sourceNvd: "NVD", sourceNuclei: "Nuclei", sourceHackerone: "HackerOne",
      sourceCisa: "CISA KEV", sourceEpss: "EPSS", unknown: "غير معروف",
      runSuccess: "ناجحة", runPartial: "جزئية", runFailed: "فاشلة", runRunning: "قيد التشغيل",
      status: "الحالة", started: "بدأت", duration: "المدة", fetched: "تم جلبها",
      inserted: "جديدة", updated: "محدثة", failed: "فاشلة", errors: "ملخص الخطأ",
      noDescription: "لا يوجد وصف متاح.", typeCve: "ثغرة CVE", typeNuclei: "قالب Nuclei",
      typeDisclosure: "إفصاح عام", sourceLabel: "المصدر", sourceId: "معرّف المصدر",
      cveId: "معرّف CVE", kind: "نوع السجل", publishedAt: "تاريخ النشر",
      updatedAt: "آخر تحديث للمصدر", statusLabel: "حالة السجل", techniqueLabel: "الأسلوب",
      cvssMetrics: "المقاييس", references: "المراجع", products: "المنتجات المتأثرة",
      tags: "الوسوم", history: "سجل التغييرات", metadata: "بيانات المصدر",
      description: "الوصف",
      metricVersion: "الإصدار", score: "الدرجة", metricSource: "مصدر المقياس",
      noMetrics: "لا توجد مقاييس.", noReferences: "لا توجد مراجع.",
      noProducts: "لا توجد منتجات مرتبطة.", noHistory: "لا يوجد سجل تغييرات.",
      noTags: "لا توجد وسوم.", noMetadata: "لا توجد بيانات إضافية.",
      oldValue: "السابق", newValue: "الجديد", changed: "وقت التغيير",
      technologyRecords: "{count} سجل", openReference: "فتح المرجع ↗",
      currentPageOnly: "تم تصدير النتائج الظاهرة في هذه الصفحة فقط.",
      exportEmpty: "لا توجد نتائج لتصديرها.", dateRangeError: "تاريخ البداية يجب أن يسبق تاريخ النهاية.",
      requestError: "تعذر إكمال الطلب. رمز الحالة: {status}.",
      networkError: "تعذر الاتصال بواجهة API. تحقق من الإعدادات والاتصال.",
      requestTimeout: "انتهت مهلة الاتصال بواجهة API.",
      rateLimited: "تم تجاوز حد الطلبات. انتظر قليلاً ثم حاول مجدداً.",
      fromDate: "من تاريخ", untilDate: "حتى تاريخ",
      totalCount: "إجمالي العناصر", currentPage: "الصفحة الحالية",
      unavailable: "غير متاح", lastUpdated: "آخر تحديث: {time}",
      scoreLabel: "CVSS", notReported: "غير مذكور",
    },
    en: {
      workspace: "WORKSPACE", dashboard: "Dashboard", archive: "Vulnerability archive",
      technologies: "Technologies", analytics: "Analytics", sources: "Sources",
      system: "System status", publicArchive: "Public research archive", about: "About",
      platform: "Vulnerability intelligence", connecting: "Connecting", refresh: "Refresh",
      overview: "OVERVIEW · PUBLICLY DISCLOSED DATA", dashboardIntro: "Live summary of the archive and connected source activity.",
      distribution: "DISTRIBUTION", severityDistribution: "Records by severity",
      intelligenceSources: "INTELLIGENCE SOURCES", sourceActivity: "Source activity",
      latestRecords: "LATEST RECORDS", recentlyUpdated: "Recently added or updated",
      browseArchive: "Browse archive →", searchAndFilter: "SEARCH & FILTER",
      archiveIntro: "Search documented records by source, type, and technology.",
      search: "Search", searchPlaceholder: "CVE or keywords", technologyPlaceholder: "Technology (e.g. WordPress)",
      allSources: "All sources", allSeverities: "All severities", allTypes: "All types",
      previous: "Previous", next: "Next", exportPage: "Export page",
      record: "Record", source: "Source", type: "Type", severity: "Severity",
      published: "Published", technology: "Technology", searchToBegin: "Search to browse records.",
      ecosystem: "TECHNOLOGY ECOSYSTEM", techIntro: "Technologies extracted from source text and explicit source data.",
      trends: "ARCHIVE TRENDS", analyticsIntro: "Aggregated database counts, not a measure of active exploitation.",
      interpretation: "INTERPRETATION", indicators: "Independent indicators",
      indicatorNote: "CVSS describes vulnerability severity, EPSS estimates exploitation likelihood, and CISA KEV indicates inclusion in the Known Exploited Vulnerabilities catalog. These indicators are not combined into one score.",
      provenance: "PROVENANCE & UPDATES", sourcesIntro: "Latest collection run recorded for each source.",
      operations: "OPERATIONS", systemIntro: "Health, readiness, and ingestion-run status.",
      ingestionHistory: "INGESTION HISTORY", latestRuns: "Latest source runs",
      aboutTitle: "Research archive of public disclosures",
      disclaimer: "This platform is an educational and research archive of publicly disclosed security vulnerability information. It does not provide scanning or exploitation tools or instructions to attack systems.",
      metricDisclaimer: "A Nuclei template does not establish that a live server is vulnerable. EPSS is a probability estimate, not evidence that exploitation occurred.",
      publicDataOnly: "Public data only · No scanning or exploitation", recordDetails: "Record details",
      totalRecords: "Total records", newThisWeek: "Added this week", cveRecords: "CVE records",
      recordsInArchive: "In the database", firstSeenWeek: "First seen in the last 7 days",
      indexedCves: "CVE records indexed", catalogRecords: "From the CISA catalog",
      apiHealth: "API health", databaseReady: "Database readiness",
      healthz: "API service check", readyz: "Database connection",
      sourcesProcessed: "Sources processed",
      databaseOnline: "Connected", databaseOffline: "Unavailable",
      kevRecords: "Listed in CISA KEV", nucleiTemplates: "Nuclei templates",
      publicDisclosures: "Public disclosures", severityCritical: "Critical", severityHigh: "High",
      severityMedium: "Medium", severityLow: "Low", severityInfo: "Informational",
      severityUnknown: "Unknown", noSources: "No ingestion runs recorded.",
      noRecords: "No matching records.", noTechnologies: "No technologies in the archive.",
      noRecent: "No records to display.", loadingFailed: "Unable to load data.",
      apiMissing: "API URL is not configured. Update web/config.js before deployment.",
      apiOnline: "API available", apiOffline: "API unavailable",
      apiWarning: "API available; database is not ready",
      countLabel: "results", pageOf: "Page {page} of {pages}",
      sourceNvd: "NVD", sourceNuclei: "Nuclei", sourceHackerone: "HackerOne",
      sourceCisa: "CISA KEV", sourceEpss: "EPSS", unknown: "Unknown",
      runSuccess: "Success", runPartial: "Partial", runFailed: "Failed", runRunning: "Running",
      status: "Status", started: "Started", duration: "Duration", fetched: "Fetched",
      inserted: "Inserted", updated: "Updated", failed: "Failed", errors: "Error summary",
      noDescription: "No description available.", typeCve: "CVE vulnerability", typeNuclei: "Nuclei template",
      typeDisclosure: "Public disclosure", sourceLabel: "Source", sourceId: "Source ID",
      cveId: "CVE ID", kind: "Record type", publishedAt: "Published", updatedAt: "Source updated",
      statusLabel: "Record status", techniqueLabel: "Technique", cvssMetrics: "Metrics",
      references: "References", products: "Affected products", tags: "Tags",
      history: "Change history", metadata: "Source metadata", metricVersion: "Version",
      description: "Description",
      score: "Score", metricSource: "Metric source", noMetrics: "No metrics.",
      noReferences: "No references.", noProducts: "No related products.",
      noHistory: "No change history.", noTags: "No tags.", noMetadata: "No additional metadata.",
      oldValue: "Previous", newValue: "New", changed: "Changed",
      technologyRecords: "{count} records", openReference: "Open reference ↗",
      currentPageOnly: "Only the results shown on this page were exported.",
      exportEmpty: "There are no results to export.", dateRangeError: "The start date must be before the end date.",
      requestError: "The request failed. Status code: {status}.",
      networkError: "Could not connect to the API. Check configuration and network.",
      requestTimeout: "The API request timed out.", rateLimited: "Rate limit reached. Wait briefly and try again.",
      fromDate: "From date", untilDate: "Through date", totalCount: "Total records",
      currentPage: "Current page", unavailable: "Unavailable", lastUpdated: "Last updated: {time}",
      scoreLabel: "CVSS", notReported: "Not reported",
    },
  };

  const byId = (id) => document.getElementById(id);
  const label = (key) => labels[state.language][key] || key;
  const number = (value) => new Intl.NumberFormat(state.language === "ar" ? "ar" : "en").format(value);
  const sourceNames = {
    nvd: "sourceNvd",
    nuclei: "sourceNuclei",
    hackerone: "sourceHackerone",
    cisa_kev: "sourceCisa",
    epss: "sourceEpss",
  };
  const kindNames = {
    cve: "typeCve",
    nuclei_template: "typeNuclei",
    public_disclosure: "typeDisclosure",
  };

  function format(key, values = {}) {
    return label(key).replace(/\{(\w+)\}/g, (_, name) => String(values[name] ?? ""));
  }

  async function loadAnalytics() {
    try {
      const stats = await apiGet("stats");
      renderDashboardStats(stats);
    } catch (error) {
      showError(byId("analytics-stats"), errorMessage(error));
    }
  }

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function setText(nodeOrId, text) {
    const node = typeof nodeOrId === "string" ? byId(nodeOrId) : nodeOrId;
    if (node) node.textContent = text;
  }

  function applyLanguage() {
    const isArabic = state.language === "ar";
    document.documentElement.lang = state.language;
    document.documentElement.dir = isArabic ? "rtl" : "ltr";
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      node.textContent = label(node.dataset.i18n);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((node) => {
      node.placeholder = label(node.dataset.i18nPlaceholder);
    });
    byId("language-toggle").textContent = isArabic ? "EN" : "ع";
    byId("language-toggle").setAttribute("aria-label", isArabic ? "Switch to English" : "التبديل إلى العربية");
    byId("filter-since").setAttribute("aria-label", label("fromDate"));
    byId("filter-until").setAttribute("aria-label", label("untilDate"));
    byId("page-title").textContent = label(state.currentView);
    document.title = `Vuln Intelligence Platform · ${label(state.currentView)}`;
    if (state.results.length) renderResults(state.results, state.total, state.page);
    if (state.currentView === "dashboard") loadDashboard(false);
    if (state.currentView === "analytics") loadAnalytics();
    if (state.currentView === "archive" && state.results.length) updateResultsToolbar();
    if (state.currentView === "technologies") loadTechnologies();
    if (state.currentView === "sources" || state.currentView === "system") loadSourceViews();
  }

  function showApiState(kind, text) {
    const indicator = byId("api-indicator");
    indicator.className = `api-indicator ${kind}`;
    const statusText = indicator.querySelector("span:last-child");
    statusText.textContent = text;
  }

  function errorMessage(error) {
    if (error && error.name === "AbortError") return label("requestTimeout");
    if (error && error.status === 429) return label("rateLimited");
    if (error && error.status) return format("requestError", { status: error.status });
    if (error && error.message === "API_NOT_CONFIGURED") return label("apiMissing");
    return label("networkError");
  }

  async function apiGet(path, params = {}) {
    if (!config.apiBase) {
      const error = new Error("API_NOT_CONFIGURED");
      error.message = "API_NOT_CONFIGURED";
      showApiState("is-offline", label("apiMissing"));
      throw error;
    }
    const url = new URL(`${config.apiBase}/${path.replace(/^\/+/, "")}`);
    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== "") url.searchParams.set(key, value);
    });
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch(url, {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "omit",
        redirect: "error",
        signal: controller.signal,
      });
      if (!response.ok) {
        const error = new Error("API_REQUEST_FAILED");
        error.status = response.status;
        throw error;
      }
      const payload = await response.json();
      showApiState("is-online", label("apiOnline"));
      return payload;
    } catch (error) {
      if (error && error.status === 503) showApiState("is-warning", label("apiWarning"));
      else if (error && error.status === 429) showApiState("is-warning", label("rateLimited"));
      else showApiState("is-offline", label("apiOffline"));
      throw error;
    } finally {
      window.clearTimeout(timeout);
    }
  }

  function showError(container, message) {
    container.replaceChildren(element("div", "error-box", message));
  }

  function showEmpty(container, message) {
    container.replaceChildren(element("div", "empty-state", message));
  }

  function makeStat(title, value, note) {
    const card = element("article", "stat-card");
    const formattedValue = typeof value === "number" ? number(value) : value;
    card.append(element("span", "", title), element("strong", "", formattedValue), element("small", "", note));
    return card;
  }

  function severityName(severity) {
    const keys = {
      critical: "severityCritical", high: "severityHigh", medium: "severityMedium",
      low: "severityLow", info: "severityInfo", unknown: "severityUnknown",
    };
    return label(keys[severity] || "severityUnknown");
  }

  function renderSeverityChart(stats) {
    const container = byId("severity-chart");
    const values = [
      ["critical", stats.critical], ["high", stats.high], ["medium", stats.medium],
      ["low", stats.low], ["info", stats.info], ["unknown", stats.unknown],
    ];
    const max = Math.max(1, ...values.map((entry) => Number(entry[1]) || 0));
    container.replaceChildren();
    values.forEach(([severity, count]) => {
      const row = element("div", "bar-row");
      const name = element("span", "", severityName(severity));
      const track = element("progress", `bar-track ${severity}`);
      track.max = max;
      track.value = Number(count) || 0;
      track.setAttribute("aria-label", `${severityName(severity)}: ${number(count)}`);
      row.append(name, track, element("span", "bar-value", number(count)));
      container.append(row);
    });
  }

  function sourceName(source) {
    return label(sourceNames[source] || "unknown");
  }

  function sourceStateName(status) {
    return label({
      success: "runSuccess",
      partial: "runPartial",
      failed: "runFailed",
      running: "runRunning",
    }[status] || "unknown");
  }

  function renderSourceActivity(statuses, container = byId("source-chart")) {
    container.replaceChildren();
    if (!statuses.length) return showEmpty(container, label("noSources"));
    statuses.forEach((run) => {
      const row = element("div", "source-row");
      const source = element("span", "source-name", sourceName(run.source));
      const count = Number(run.inserted_count || 0) + Number(run.updated_count || 0);
      const records = element("span", "", `${number(count)} ${label("countLabel")}`);
      const stateName = element("span", `source-state ${run.status}`, sourceStateName(run.status));
      row.append(source, records, stateName);
      container.append(row);
    });
  }

  function displayDate(value) {
    if (!value) return label("notReported");
    const parsed = new Date(value);
    if (Number.isNaN(parsed.getTime())) return label("notReported");
    return new Intl.DateTimeFormat(state.language === "ar" ? "ar" : "en", {
      dateStyle: "medium",
      timeStyle: "short",
    }).format(parsed);
  }

  function createRecordRow(record, detailed = false) {
    const row = element("div", "record-row");
    const identity = element("div");
    identity.append(
      element("span", "record-title", record.cve_id || record.title || record.source_id),
      element("span", "record-subtitle", record.cve_id ? record.title : record.source_id),
    );
    const description = element("div", "record-description", record.description || label("noDescription"));
    const source = element("span", "record-source", sourceName(record.source));
    const date = element("span", "record-date", displayDate(record.published_at));
    row.append(identity, description, source, date);
    if (!detailed) {
      row.tabIndex = 0;
      row.setAttribute("role", "button");
      row.setAttribute("aria-label", record.title || record.source_id);
      row.addEventListener("click", () => openRecord(record.id));
      row.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          openRecord(record.id);
        }
      });
    }
    return row;
  }

  function renderRecent(records) {
    const container = byId("recent-records");
    if (!records.length) return showEmpty(container, label("noRecent"));
    container.replaceChildren(...records.map((record) => createRecordRow(record)));
  }

  function renderDashboardStats(stats) {
    const cards = [
      makeStat(label("totalRecords"), stats.total_records, label("recordsInArchive")),
      makeStat(label("newThisWeek"), stats.new_this_week, label("firstSeenWeek")),
      makeStat(label("cveRecords"), stats.cve_records, label("indexedCves")),
      makeStat(label("kevRecords"), stats.kev_records, label("catalogRecords")),
    ];
    byId("dashboard-stats").replaceChildren(...cards);
    byId("analytics-stats").replaceChildren(
      makeStat(label("totalRecords"), stats.total_records, label("recordsInArchive")),
      makeStat(label("cveRecords"), stats.cve_records, label("indexedCves")),
      makeStat(label("nucleiTemplates"), stats.nuclei_templates, label("sourceNuclei")),
      makeStat(label("publicDisclosures"), stats.public_disclosures, label("sourceHackerone")),
    );
    renderSeverityChart(stats);
  }

  function showDashboardError(message) {
    showError(byId("dashboard-stats"), message);
    showError(byId("severity-chart"), message);
    showError(byId("recent-records"), message);
  }

  async function loadDashboard(updateIndicator = true) {
    if (updateIndicator) showApiState("", label("connecting"));
    const [statsResult, recordsResult, sourceResult, readinessResult] = await Promise.allSettled([
      apiGet("stats"),
      apiGet("search", { page: 1, page_size: 5 }),
      apiGet("sources/status"),
      apiGet("readyz"),
    ]);
    if (statsResult.status === "fulfilled") {
      renderDashboardStats(statsResult.value);
      byId("last-updated").textContent = format("lastUpdated", { time: displayDate(new Date().toISOString()) });
    } else {
      showDashboardError(errorMessage(statsResult.reason));
    }
    if (recordsResult.status === "fulfilled") renderRecent(recordsResult.value.results);
    else showError(byId("recent-records"), errorMessage(recordsResult.reason));
    if (sourceResult.status === "fulfilled") {
      renderSourceActivity(sourceResult.value);
      renderSourceCards(sourceResult.value);
    } else {
      showError(byId("source-chart"), errorMessage(sourceResult.reason));
    }
    if (readinessResult.status === "fulfilled") showApiState("is-online", label("apiOnline"));
    else if (readinessResult.reason && readinessResult.reason.status === 503) showApiState("is-warning", label("apiWarning"));
    else if (statsResult.status === "rejected" && statsResult.reason.message === "API_NOT_CONFIGURED") showApiState("is-offline", label("apiMissing"));
    else showApiState("is-offline", label("apiOffline"));
  }

  function updateResultsToolbar() {
    const pages = Math.max(1, Math.ceil(state.total / pageSize));
    setText("results-count", `${number(state.total)} ${label("countLabel")}`);
    setText("page-label", format("pageOf", { page: number(state.page), pages: number(pages) }));
    byId("previous-page").disabled = state.page <= 1;
    byId("next-page").disabled = state.page >= pages;
    byId("export-button").disabled = state.results.length === 0;
  }

  function renderResults(results, total, page) {
    state.results = results;
    state.total = total;
    state.page = page;
    const body = byId("results-body");
    body.replaceChildren();
    if (!results.length) {
      const tr = element("tr");
      const td = element("td", "table-message", label("noRecords"));
      td.colSpan = 7;
      tr.append(td);
      body.append(tr);
      updateResultsToolbar();
      return;
    }
    results.forEach((record) => {
      const tr = element("tr");
      tr.dataset.recordId = record.id;
      tr.tabIndex = 0;
      tr.addEventListener("click", () => openRecord(record.id));
      tr.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          openRecord(record.id);
        }
      });
      const titleCell = element("td");
      const title = element("a", "record-link", record.cve_id || record.title || record.source_id);
      title.href = "#";
      title.addEventListener("click", (event) => {
        event.preventDefault();
        event.stopPropagation();
        openRecord(record.id);
      });
      titleCell.append(title);
      tr.append(
        titleCell,
        element("td", "", sourceName(record.source)),
        element("td", "", label(kindNames[record.record_kind] || "unknown")),
      );
      const severityCell = element("td");
      severityCell.append(element("span", `severity-pill ${record.severity}`, severityName(record.severity)));
      tr.append(severityCell, element("td", "", record.cvss_score == null ? "—" : Number(record.cvss_score).toFixed(1)));
      tr.append(element("td", "", displayDate(record.published_at)));
      tr.append(element("td", "", (record.technologies || []).join(", ") || "—"));
      body.append(tr);
    });
    updateResultsToolbar();
  }

  function formQuery() {
    const params = {
      q: byId("search-query").value.trim(),
      source: byId("filter-source").value,
      severity: byId("filter-severity").value,
      record_kind: byId("filter-kind").value,
      technology: byId("filter-technology").value.trim(),
      page: state.page,
      page_size: pageSize,
    };
    const since = byId("filter-since").value;
    const until = byId("filter-until").value;
    if (since) params.since = `${since}T00:00:00Z`;
    if (until) params.until = `${until}T23:59:59Z`;
    return params;
  }

  async function searchRecords(page = 1) {
    const since = byId("filter-since").value;
    const until = byId("filter-until").value;
    state.results = [];
    byId("export-button").disabled = true;
    if (since && until && since > until) {
      const row = element("tr");
      const cell = element("td", "table-message", label("dateRangeError"));
      cell.colSpan = 7;
      row.append(cell);
      byId("results-body").replaceChildren(row);
      return;
    }
    state.page = page;
    const body = byId("results-body");
    body.replaceChildren();
    const loading = element("tr");
    const loadingCell = element("td", "table-message", label("connecting"));
    loadingCell.colSpan = 7;
    loading.append(loadingCell);
    body.append(loading);
    try {
      const response = await apiGet("search", formQuery());
      renderResults(response.results, response.total, response.page);
    } catch (error) {
      const row = element("tr");
      const cell = element("td", "table-message", errorMessage(error));
      cell.colSpan = 7;
      row.append(cell);
      body.replaceChildren(row);
    }
  }

  function csvCell(value) {
    let text = value == null ? "" : String(value);
    if (/^[\s]*[=+\-@]/.test(text)) text = `'${text}`;
    return `"${text.replace(/"/g, '""')}"`;
  }

  function exportResults() {
    if (!state.results.length) {
      window.alert(label("exportEmpty"));
      return;
    }
    const headings = ["id", "source", "record_kind", "cve_id", "title", "severity", "cvss_score", "published_at", "technologies"];
    const lines = [
      headings.map(csvCell).join(","),
      ...state.results.map((record) => [
        record.id, record.source, record.record_kind, record.cve_id, record.title,
        record.severity, record.cvss_score, record.published_at,
        (record.technologies || []).join("; "),
      ].map(csvCell).join(",")),
    ];
    const blob = new Blob([`\uFEFF${lines.join("\r\n")}`], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = element("a");
    anchor.href = url;
    anchor.download = `vuln-intelligence-page-${state.page}.csv`;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    setText("results-count", `${number(state.total)} ${label("countLabel")} · ${label("currentPageOnly")}`);
  }

  function renderTechnologies(items) {
    const container = byId("technology-list");
    container.replaceChildren();
    if (!items.length) return showEmpty(container, label("noTechnologies"));
    items.forEach((item) => {
      const button = element("button", "technology-card");
      button.type = "button";
      const name = element("span");
      name.append(element("strong", "", item.name), element("small", "", label("technology")));
      button.append(name, element("span", "technology-count", number(item.vulnerability_count)));
      button.setAttribute("aria-label", `${item.name}: ${number(item.vulnerability_count)}`);
      button.addEventListener("click", () => {
        byId("search-query").value = "";
        byId("filter-technology").value = item.name;
        showView("archive");
        searchRecords(1);
      });
      container.append(button);
    });
  }

  async function loadTechnologies() {
    const container = byId("technology-list");
    try {
      renderTechnologies(await apiGet("technologies"));
    } catch (error) {
      showError(container, errorMessage(error));
    }
  }

  function renderSourceCards(statuses) {
    const container = byId("source-cards");
    container.replaceChildren();
    if (!statuses.length) return showEmpty(container, label("noSources"));
    statuses.forEach((run) => {
      const card = element("article", "source-card");
      const top = element("div", "source-card-top");
      top.append(element("h2", "", sourceName(run.source)));
      const stateText = element("span", `source-state ${run.status}`, sourceStateName(run.status));
      top.append(stateText);
      card.append(top);
      const stats = element("div", "source-metrics");
      [
        ["started", displayDate(run.started_at)],
        ["duration", run.duration_ms == null ? label("notReported") : `${number(run.duration_ms)} ms`],
        ["fetched", number(run.fetched_count)],
        ["inserted", number(run.inserted_count)],
        ["updated", number(run.updated_count)],
        ["failed", number(run.failed_count)],
      ].forEach(([key, value]) => {
        const metric = element("div");
        metric.append(element("span", "", label(key)), element("strong", "", value));
        stats.append(metric);
      });
      card.append(stats);
      if (run.error_summary) card.append(element("p", "muted", `${label("errors")}: ${run.error_summary}`));
      container.append(card);
    });
  }

  async function loadSourceViews() {
    const [sourceResult, healthResult, readyResult] = await Promise.allSettled([
      apiGet("sources/status"),
      apiGet("healthz"),
      apiGet("readyz"),
    ]);
    if (healthResult.status === "fulfilled" && readyResult.status === "fulfilled") {
      showApiState("is-online", label("apiOnline"));
    } else if (healthResult.status === "fulfilled" && readyResult.reason?.status === 503) {
      showApiState("is-warning", label("apiWarning"));
    } else if (sourceResult.reason?.message === "API_NOT_CONFIGURED") {
      showApiState("is-offline", label("apiMissing"));
    } else {
      showApiState("is-offline", label("apiOffline"));
    }
    const statuses = sourceResult.status === "fulfilled" ? sourceResult.value : null;
    if (statuses) {
      renderSourceCards(statuses);
      renderSourceActivity(statuses, byId("system-runs"));
    } else {
      showError(byId("source-cards"), errorMessage(sourceResult.reason));
      showError(byId("system-runs"), errorMessage(sourceResult.reason));
    }
    if (state.currentView === "system") {
      const sourceCount = statuses ? statuses.length : label("unavailable");
      const successCount = statuses
        ? statuses.filter((run) => run.status === "success").length
        : label("unavailable");
      const failedCount = statuses
        ? statuses.filter((run) => run.status === "failed").length
        : label("unavailable");
      byId("system-summary").replaceChildren(
        makeStat(
          label("apiHealth"),
          healthResult.status === "fulfilled" ? label("apiOnline") : label("apiOffline"),
          label("healthz"),
        ),
        makeStat(
          label("databaseReady"),
          readyResult.status === "fulfilled" ? label("databaseOnline") : label("databaseOffline"),
          label("readyz"),
        ),
        makeStat(label("runSuccess"), successCount, label("sourcesProcessed")),
        makeStat(label("runFailed"), failedCount, label("sourcesProcessed")),
      );
    }
  }

  function detailField(title, value) {
    const wrapper = element("div", "detail-field");
    wrapper.append(element("dt", "", title), element("dd", "", value));
    return wrapper;
  }

  function appendDetailList(container, title, values, emptyMessage, renderValue) {
    container.append(element("h3", "detail-section-title", title));
    if (!values || values.length === 0) {
      container.append(element("p", "muted", emptyMessage));
      return;
    }
    const list = element("div", "detail-list");
    values.forEach((value) => list.append(renderValue(value)));
    container.append(list);
  }

  function safeReferenceUrl(value) {
    try {
      const url = new URL(value);
      if (url.protocol !== "https:" || url.username || url.password) return null;
      return url;
    } catch {
      return null;
    }
  }

  function renderDetail(record) {
    setText("detail-title", record.cve_id || record.title || record.source_id);
    const container = byId("detail-content");
    container.replaceChildren();
    const grid = element("dl", "detail-grid");
    [
      [label("sourceLabel"), sourceName(record.source)],
      [label("sourceId"), record.source_id],
      [label("cveId"), record.cve_id || "—"],
      [label("kind"), label(kindNames[record.record_kind] || "unknown")],
      [label("severity"), severityName(record.severity)],
      [label("scoreLabel"), record.cvss_score == null ? "—" : Number(record.cvss_score).toFixed(1)],
      [label("publishedAt"), displayDate(record.published_at)],
      [label("updatedAt"), displayDate(record.source_updated_at)],
      [label("statusLabel"), record.vulnerability_status || label("unknown")],
      [label("techniqueLabel"), record.technique || "—"],
    ].forEach(([title, value]) => grid.append(detailField(title, value)));
    container.append(grid);
    container.append(element("h3", "detail-section-title", label("description")));
    container.append(element("p", "detail-description", record.description || label("noDescription")));

    appendDetailList(container, label("cvssMetrics"), record.metrics, label("noMetrics"), (metric) => {
      const row = element("div", "detail-field");
      row.append(element("strong", "", `${metric.metric_version || label("unknown")} · ${metric.score ?? "—"}`));
      row.append(element("p", "muted", `${metric.metric_source || label("unknown")} · ${metric.severity || label("unknown")}${metric.vector ? ` · ${metric.vector}` : ""}`));
      return row;
    });
    appendDetailList(container, label("products"), record.affected_products, label("noProducts"), (product) => {
      const name = [product.vendor, product.product].filter(Boolean).join(" / ") || product.cpe_name || label("unknown");
      const versions = [product.version_start, product.version_end].filter(Boolean).join(" – ");
      return element("div", "detail-field", `${name}${versions ? ` · ${versions}` : ""}`);
    });
    appendDetailList(container, label("tags"), record.tags, label("noTags"), (tag) => element("span", "severity-pill", tag));
    appendDetailList(container, label("references"), record.references, label("noReferences"), (reference) => {
      const url = safeReferenceUrl(reference.url);
      if (!url) return element("span", "detail-field", reference.url);
      const link = element("a", "", `${reference.source_name || url.hostname} · ${reference.reference_type || label("openReference")}`);
      link.href = url.href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      return link;
    });
    appendDetailList(container, label("history"), record.history, label("noHistory"), (entry) => {
      const row = element("div", "detail-field");
      row.append(element("strong", "", `${entry.field_name} · ${displayDate(entry.changed_at)}`));
      row.append(element("p", "muted", `${label("oldValue")}: ${JSON.stringify(entry.old_value)} · ${label("newValue")}: ${JSON.stringify(entry.new_value)}`));
      return row;
    });
    const hasMetadata = record.source_metadata && Object.keys(record.source_metadata).length > 0;
    const metadataText = hasMetadata ? JSON.stringify(record.source_metadata, null, 2) : "";
    appendDetailList(container, label("metadata"), hasMetadata ? [metadataText] : [], label("noMetadata"), (metadata) => {
      const pre = element("pre", "detail-description");
      pre.textContent = metadata;
      return pre;
    });
  }

  async function openRecord(id) {
    const dialog = byId("detail-dialog");
    setText("detail-title", id);
    showEmpty(byId("detail-content"), label("connecting"));
    if (!dialog.open) dialog.showModal();
    try {
      renderDetail(await apiGet(`vulnerabilities/${encodeURIComponent(id)}`));
    } catch (error) {
      showError(byId("detail-content"), errorMessage(error));
    }
  }

  function showView(name) {
    state.currentView = name;
    document.querySelectorAll(".view").forEach((view) => {
      view.classList.toggle("active", view.id === `view-${name}`);
    });
    document.querySelectorAll(".nav-link").forEach((button) => {
      button.classList.toggle("active", button.dataset.view === name);
    });
    byId("page-title").textContent = label(name);
    document.title = `Vuln Intelligence Platform · ${label(name)}`;
    if (name === "dashboard") loadDashboard();
    if (name === "analytics") loadAnalytics();
    if (name === "technologies") loadTechnologies();
    if (name === "sources" || name === "system") loadSourceViews();
  }

  function bindEvents() {
    document.querySelectorAll("[data-view]").forEach((button) => {
      button.addEventListener("click", () => showView(button.dataset.view));
    });
    document.querySelectorAll("[data-view-link]").forEach((link) => {
      link.addEventListener("click", (event) => {
        event.preventDefault();
        showView(link.dataset.viewLink);
      });
    });
    byId("search-form").addEventListener("submit", (event) => {
      event.preventDefault();
      searchRecords(1);
    });
    byId("previous-page").addEventListener("click", () => searchRecords(Math.max(1, state.page - 1)));
    byId("next-page").addEventListener("click", () => searchRecords(state.page + 1));
    byId("export-button").addEventListener("click", exportResults);
    byId("refresh-button").addEventListener("click", () => {
      if (state.currentView === "dashboard") loadDashboard();
      else if (state.currentView === "archive") searchRecords(state.page);
      else if (state.currentView === "technologies") loadTechnologies();
      else if (state.currentView === "sources" || state.currentView === "system") loadSourceViews();
      else loadDashboard();
    });
    byId("language-toggle").addEventListener("click", () => {
      state.language = state.language === "ar" ? "en" : "ar";
      applyLanguage();
    });
    byId("close-dialog").addEventListener("click", () => byId("detail-dialog").close());
    byId("detail-dialog").addEventListener("click", (event) => {
      if (event.target === byId("detail-dialog")) byId("detail-dialog").close();
    });
  }

  bindEvents();
  applyLanguage();
})();
