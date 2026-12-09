"""
Анализ BOTS v1: WinEventLog + DNS.
DNS ищем по полю QueryName (сверка с белым списком),
плюс отдельно ловим beaconing из body.
"""

import json
import re

import pandas as pd
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator
import seaborn as sns

plt.rcParams["font.sans-serif"] = ["SimHei", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False
sns.set_style("whitegrid")

INPUT_JSON = "botsv1.json"


# ============================================================
# ЭТАП 1. Загрузка
# ============================================================
def load_data(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    df = pd.json_normalize(data)
    df.columns = [c.removeprefix("result.") for c in df.columns]
    if "EventCode" in df.columns:
        df["EventCode_int"] = pd.to_numeric(df["EventCode"], errors="coerce").astype("Int64")
    else:
        df["EventCode_int"] = pd.NA
    return df


# ============================================================
# ЭТАП 2. WinEventLog
# ============================================================
DANGEROUS_EVENT_IDS = {
    4624: "Успешный вход",
    4625: "Неудачный вход (брутфорс)",
    4648: "Явный вход с чужими учётными данными",
    4672: "Назначение спец. привилегий (эскалация)",
    4688: "Создание процесса",
    4689: "Завершение процесса",
    4697: "Установка службы",
    4698: "Создание запланированного задания",
    4703: "Изменение прав токена (эскалация)",
    4720: "Создание учётной записи",
    4728: "Добавление в глобальную группу",
    4732: "Добавление в локальную группу",
    1102: "Очистка журнала аудита",
}


def suspicious_winevent(df):
    sub = df[df["EventCode_int"].isin(DANGEROUS_EVENT_IDS.keys())].copy()
    sub["reason"] = sub["EventCode_int"].map(DANGEROUS_EVENT_IDS)
    return sub


# ============================================================
# ЭТАП 2. DNS
# ============================================================
ALLOWED_DOMAINS = [
    "google.com", "googleapis.com", "gstatic.com",
    "microsoft.com", "windows.com", "windowsupdate.com",
    "msftncsi.com", "msftconnecttest.com", "live.com", "office.com",
    "yandex.ru", "yandex.net",
    "splunk.com", "cloudflare.com", "akamai.net",
]


def _is_allowed(domain):
    if not isinstance(domain, str) or not domain:
        return False
    d = domain.lower().rstrip(".")
    return any(d == a or d.endswith("." + a) for a in ALLOWED_DOMAINS)


BEACON_RE = re.compile(r"DNS beaconing suspected for\s+([^\s]+)", re.I)
QUERY_RE = re.compile(r"DNS query executed for\s+([^\s]+)", re.I)


def suspicious_dns(df):
    rows = []
    qn_series = df.get("QueryName", pd.Series(index=df.index, dtype=object))
    body_series = df.get("body", pd.Series(index=df.index, dtype=object)).astype(str)

    for idx in df.index:
        qn = qn_series.get(idx)
        body = body_series.get(idx)

        domain, reason = None, None

        # 1) Beaconing — приоритетный признак
        m = BEACON_RE.search(body)
        if m:
            domain, reason = m.group(1), "DNS beaconing (подозрение на C2)"
        # 2) Обычный DNS-запрос: QueryName или body
        elif isinstance(qn, str) and qn:
            domain, reason = qn, "Домен вне белого списка"
        else:
            m = QUERY_RE.search(body)
            if m:
                domain, reason = m.group(1), "Домен вне белого списка"

        if domain is None:
            continue

        # Обычные домены фильтруем по белому списку; beaconing оставляем всегда
        if reason == "Домен вне белого списка" and _is_allowed(domain):
            continue

        rows.append({
            "offset": df.at[idx, "offset"] if "offset" in df.columns else None,
            "query": domain,
            "reason": reason,
            "src": df.at[idx, "src"] if "src" in df.columns else None,
        })

    return pd.DataFrame(rows)


# ============================================================
# ЭТАП 3. Визуализация: два графика на одной картинке
# ============================================================
def plot_both(sus_win, sus_dns, top_n=10, filename="top10_suspicious.png"):
    fig, axes = plt.subplots(
        1, 2, figsize=(18, 7),
        gridspec_kw={"width_ratios": [1.1, 1]},
    )

    # ---------- левая панель: WinEventLog ----------
    ax1 = axes[0]
    if not sus_win.empty:
        counts_w = (
            sus_win.groupby(["EventCode_int", "reason"]).size()
                   .reset_index(name="count")
                   .sort_values("count", ascending=False).head(top_n)
        )
        counts_w["label"] = counts_w["EventCode_int"].astype(str) + " - " + counts_w["reason"]
        sns.barplot(data=counts_w, y="label", x="count",
                    hue="label", palette="Reds_r", legend=False, ax=ax1)
        for i, v in enumerate(counts_w["count"]):
            ax1.text(v + 0.3, i, str(v), va="center", fontsize=10)
        ax1.xaxis.set_major_locator(MaxNLocator(integer=True))
        ax1.set_title(f"WinEventLog: топ-{top_n} опасных событий",
                      fontsize=13, fontweight="bold")
        ax1.set_xlabel("Количество событий")
        ax1.set_ylabel("")
    else:
        ax1.text(0.5, 0.5, "Нет подозрительных событий WinEventLog",
                 ha="center", va="center", transform=ax1.transAxes)
        ax1.set_axis_off()

    # ---------- правая панель: DNS ----------
    ax2 = axes[1]
    if not sus_dns.empty:
        # Группируем по домену; если у одного домена несколько причин —
        # склеим их в одну подпись через " / ", чтобы не терять информацию
        grp = (
            sus_dns.groupby("query")
                   .agg(count=("query", "size"),
                        reasons=("reason", lambda s: " / ".join(sorted(set(s)))))
                   .reset_index()
                   .sort_values("count", ascending=False)
                   .head(top_n)
        )
        # Домен оставляем как есть (без причины) — причина уйдёт в цвет/легенду
        sns.barplot(
            data=grp, x="query", y="count",
            hue="reasons", palette="OrRd", dodge=False, ax=ax2,
        )
        for i, v in enumerate(grp["count"]):
            ax2.text(i, v + 0.05, str(v), ha="center", va="bottom", fontsize=10)

        ax2.yaxis.set_major_locator(MaxNLocator(integer=True))
        ax2.set_title(f"DNS: топ-{top_n} подозрительных доменов",
                      fontsize=13, fontweight="bold")
        ax2.set_xlabel("")
        ax2.set_ylabel("Количество запросов")
        # Подписи доменов поворачиваем и выравниваем, чтобы не наезжали друг на друга
        ax2.set_xticklabels(ax2.get_xticklabels(), rotation=35, ha="right")
        # Легенду причин выносим под график, чтобы не сжимала plot area
        ax2.legend(title="Причина", loc="upper center",
                   bbox_to_anchor=(0.5, -0.22), ncol=2, frameon=False)
    else:
        ax2.text(0.5, 0.5, "Нет подозрительных DNS-событий",
                 ha="center", va="center", transform=ax2.transAxes)
        ax2.set_axis_off()

    fig.suptitle("Топ подозрительных событий BOTS v1", fontsize=15, fontweight="bold")
    plt.tight_layout(rect=[0, 0, 1, 0.95])
    plt.savefig(filename, dpi=150, bbox_inches="tight")
    plt.show()


# ============================================================
# Главный сценарий
# ============================================================
if __name__ == "__main__":
    df = load_data(INPUT_JSON)
    print(f"Всего событий: {len(df)}")

    sus_win = suspicious_winevent(df)
    print(f"Опасных WinEventLog-событий: {len(sus_win)}")

    sus_dns = suspicious_dns(df)
    print(f"Подозрительных DNS-событий: {len(sus_dns)}")
    if len(sus_dns):
        print(sus_dns[["offset", "query", "reason", "src"]].to_string(index=False))

    plot_both(sus_win, sus_dns, top_n=10, filename="top10_suspicious.png")
    print("Готово: top10_suspicious.png")