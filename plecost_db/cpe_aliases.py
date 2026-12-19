"""CPE (vendor, product) -> wordpress.org slug where the canonicalised CPE product is NOT the slug.

NVD names CPE products with their own spelling ("website_builder" for Elementor, "seo" for Rank Math). When the
canonical product string happens to be ANOTHER wordpress.org slug (the oracle confirms it), the mapper would
attribute the CVE to that unrelated plugin. Every entry here was found in the 2002 backfill (tools/mapping-audit-2026-12-19.md):
at least two CVEs whose own wordpress.org/patchstack reference URLs name this slug, none naming the canonical one.
The last nine also have WPVulnerability agreeing (it lists the CVE under the alias and none under the canonical slug).
Add a pair only with that evidence; a pair whose CVEs disagree on the slug must not be listed.
"""
from __future__ import annotations

from typing import Final

CPE_SLUG_ALIASES: Final[dict[tuple[str, str], str]] = {
    ("3cx", "live_chat"): "wp-live-chat-support",
    ("backup-guard", "backup_guard"): "backup",
    ("bestwebsoft", "smtp"): "bws-smtp",
    ("bitapps", "contact_form_builder"): "bit-form",
    ("blackandwhitedigital", "bookpress"): "book-press",
    ("brainstormforce", "ultimate_addons_for_beaver_builder"): "ultimate-addons-for-beaver-builder-lite",
    ("businessdirectoryplugin", "business_directory"): "business-directory-plugin",
    ("codedropz", "drag_and_drop_multiple_file_upload_-_contact_form_7"): "drag-and-drop-multiple-file-upload-contact-form-7",
    ("codepeople", "contact_form_email"): "contact-form-to-email",
    ("creativeinteractivemedia", "real3d_flipbook"): "real3d-flipbook-lite",
    ("cubewp", "cubewp"): "cubewp-framework",
    ("cusrev", "customer_reviews_for_woocommerce"): "customer-reviews-woocommerce",
    ("custom_body_class_project", "custom_body_class"): "wp-custom-body-class",
    ("delower", "wp_to_do"): "wp-todo",
    ("donations_project", "donations"): "nd-donations",
    ("dynamiapps", "frontend_admin"): "acf-frontend-form-element",
    ("elementor", "website_builder"): "elementor",
    ("elula", "wsdesk"): "elex-helpdesk-customer-support-ticket-system",
    ("etoilewebdesign", "front_end_users"): "front-end-only-users",
    ("ewww", "image_optimizer"): "ewww-image-optimizer",
    ("filemanagerpro", "file_manager"): "wp-file-manager",
    ("full", "full_-_customer"): "full-customer",
    ("greenshiftwp", "greenshift_-_animation_and_page_builder_blocks"): "greenshift-animation-and-page-builder-blocks",
    ("ibericode", "mailchimp"): "mailchimp-for-wp",
    ("ip2location", "country_blocker"): "ip2location-country-blocker",
    ("kaliforms", "contact_form_builder"): "kali-forms",
    ("kylephillips", "nested_pages"): "wp-nested-pages",
    ("mediavine", "create"): "mediavine-create",
    ("melapress", "wp_activity_log"): "wp-security-audit-log",
    ("ninjateam", "click_to_chat"): "support-chat",
    ("niteothemes", "cmp"): "cmp-coming-soon-maintenance",
    ("orbisius", "child_theme_creator"): "orbisius-child-theme-creator",
    ("oxilab", "accordions"): "accordions-or-faqs",
    ("pinpoint", "pinpoint_booking_system"): "booking-system",
    ("pluginus", "woot"): "profit-products-tables-for-woocommerce",
    ("properfraction", "profilepress"): "wp-user-avatar",
    ("quantumcloud", "wpbot"): "chatbot",
    ("rankmath", "seo"): "seo-by-rank-math",
    ("reputeinfosystems", "bookingpress"): "bookingpress-appointment-booking",
    ("seopress", "seopress"): "wp-seopress",
    ("siteorigin", "page_builder"): "siteorigin-panels",
    ("staxwp", "stax"): "stax-addons-for-elementor",
    ("supsystic", "easy_google_maps"): "google-maps-easy",
    ("supsystic", "photo_gallery"): "gallery-by-supsystic",
    ("supsystic", "popup"): "popup-by-supsystic",
    ("supsystic", "social_share_buttons"): "social-share-buttons-by-supsystic",
    ("themehunk", "mega_menu"): "themehunk-megamenu-plus",
    ("themeisle", "multiple_page_generator"): "multiple-pages-generator-by-porthas",
    ("themepoints", "super_testimonials"): "super-testimonial",
    ("themeum", "tutor_lms_-_migration_tool"): "tutor-lms-migration-tool",
    ("tinymce", "color_picker"): "tinymce-colorpicker",
    ("tms-outsource", "wpdatatables_lite"): "wpdatatables",
    ("total-soft", "event_calendar"): "calendar-event",
    ("vanderwijk", "content_blocks"): "custom-post-widget",
    ("vr_calendar_project", "vr_calendar"): "vr-calendar-sync",
    ("watchtowerhq", "watchtower"): "watchtowerhq",
    ("webfactoryltd", "under_construction"): "under-construction-page",
    ("wedevs", "wp_project_manager"): "wedevs-project-manager",
    ("weplugins", "wp_maps"): "wp-google-map-plugin",
    ("wpbookingcalendar", "booking_calendar"): "booking",
    ("wpeka", "wp_cookie_consent"): "gdpr-cookie-consent",
    ("wpextended", "wp_extended"): "wpextended",
    ("wpfactory", "customer_email_verification_for_woocommerce"): "emails-verification-for-woocommerce",
    ("wpfactory", "wishlist_for_woocommerce"): "wish-list-for-woocommerce",
    ("wpsoul", "greenshift"): "greenshift-animation-and-page-builder-blocks",
    ("wpwax", "team"): "adl-team",
    ("wpwhitesecurity", "wp_activity_log"): "wp-security-audit-log",
    ("yotuwp", "video_gallery"): "yotuwp-easy-youtube-embed",
    ("brainstormforce", "starter_templates"): "astra-sites",
    ("ays-pro", "photo_gallery"): "gallery-photo-gallery",
    ("heateor", "social_login"): "heateor-social-login",
    ("agilelogix", "store_locator"): "agile-store-locator",
    ("total-soft", "video_gallery"): "gallery-videos",
    ("wow-company", "button_generator"): "button-generation",
    ("gtm4wp", "google_tag_manager"): "duracelltomi-google-tag-manager",
    ("holithemes", "click_to_chat"): "click-to-chat-for-whatsapp",
    ("givewp", "givewp"): "give",  # 46 CVEs of this CPE name wordpress.org/plugins/give in their references, none "givewp"
    ("google_xml_sitemaps_project", "google_xml_sitemaps"): "google-sitemap-generator",
    # Ninja Forms: same affected product text as the ninjaforms:ninja_forms CVEs (references name ninja-forms) and
    # WPVulnerability lists both CVEs under ninja-forms (CVE-2021-24381, CVE-2023-4109); one CVE per spelling, so
    # the "two CVEs" bar above is met by the shared product text instead.
    ("ninjaforms", "contact_form"): "ninja-forms",
    ("ninjaforms", "ninja_forms_contact_form"): "ninja-forms",
}

# (vendor, product) pairs whose canonical slug is ANOTHER vendor's plugin and whose real slug is unknown: never mapped to
# that slug. Evidence: >= 3 CVEs of the pair, none listed by WPVulnerability under the slug while it tracks the slug's
# own CVEs (tools/mapping-audit-2026-12-19.md). The CVE then falls to the packageName/reference tiers or stays unmapped.
CPE_NOT_THAT_SLUG: Final[frozenset[tuple[str, str]]] = frozenset({
    ("inisev", "redirection"),
    ("bestwebsoft", "gallery"),
    ("wpdevart", "gallery"),
    ("wpbakery", "page_builder"),
    ("10web", "slider"),
    ("pickplugins", "team_showcase"),
    ("ays-pro", "popup_box"),
    ("nicdark", "cost_calculator"),
    ("logichunt", "logo_slider"),
    ("wp-dreams", "ajax_search"),
})
