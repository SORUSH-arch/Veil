package dev.veil.android.core

/**
 * ISO-3166 alpha-2 country code to BCP-47 locale mapper matching desktop core/cdp_engine.py.
 */
object CountryLocaleMapper {
    val COUNTRY_TO_LOCALE: Map<String, String> = mapOf(
        "US" to "en-US", "GB" to "en-GB", "CA" to "en-CA", "AU" to "en-AU",
        "NZ" to "en-NZ", "IE" to "en-IE", "ZA" to "en-ZA", "DE" to "de-DE",
        "AT" to "de-AT", "CH" to "de-CH", "NL" to "nl-NL", "BE" to "nl-BE",
        "LU" to "fr-LU", "FR" to "fr-FR", "ES" to "es-ES", "IT" to "it-IT",
        "PT" to "pt-PT", "SE" to "sv-SE", "NO" to "nb-NO", "DK" to "da-DK",
        "FI" to "fi-FI", "IS" to "is-IS", "PL" to "pl-PL", "CZ" to "cs-CZ",
        "SK" to "sk-SK", "RO" to "ro-RO", "BG" to "bg-BG", "HU" to "hu-HU",
        "HR" to "hr-HR", "SI" to "sl-SI", "RS" to "sr-RS", "UA" to "uk-UA",
        "LT" to "lt-LT", "LV" to "lv-LV", "EE" to "et-EE", "GR" to "el-GR",
        "CY" to "el-CY", "TR" to "tr-TR", "IL" to "he-IL", "AE" to "ar-AE",
        "SA" to "ar-SA", "QA" to "ar-QA", "EG" to "ar-EG", "MA" to "ar-MA",
        "SG" to "en-SG", "MY" to "ms-MY", "ID" to "id-ID", "TH" to "th-TH",
        "VN" to "vi-VN", "PH" to "en-PH", "JP" to "ja-JP", "KR" to "ko-KR",
        "HK" to "zh-HK", "TW" to "zh-TW", "CN" to "zh-CN", "IN" to "en-IN",
        "PK" to "ur-PK", "IR" to "fa-IR", "BR" to "pt-BR", "MX" to "es-MX",
        "AR" to "es-AR", "CL" to "es-CL", "CO" to "es-CO", "PE" to "es-PE",
        "RU" to "ru-RU", "KZ" to "kk-KZ", "GE" to "ka-GE", "AM" to "hy-AM",
        "MD" to "ro-MD", "AL" to "sq-AL"
    )

    fun countryToLocale(countryCode: String?): String =
        COUNTRY_TO_LOCALE[countryCode?.trim()?.uppercase()] ?: "en-US"

    fun buildAcceptLanguageHeader(countryCode: String?): String {
        val locale = countryToLocale(countryCode)
        val lang = locale.substringBefore('-')
        return if (lang.equals("en", ignoreCase = true)) {
            "$locale,en;q=0.9"
        } else {
            "$locale,$lang;q=0.9,en-US;q=0.7,en;q=0.6"
        }
    }
}
