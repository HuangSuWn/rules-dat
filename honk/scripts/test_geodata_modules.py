#!/usr/bin/env python3
import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("build-geo.py")
spec = importlib.util.spec_from_file_location("honk_build_geo_facade", SCRIPT)
geo = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(geo)

from geodata import buckets, build_reports, codec, config, constants, custom, domain_pipeline, domains, finalize, ip_buckets, network, reporting, sources


class GeodataFacadeTests(unittest.TestCase):
    def test_video_custom_domains_include_kuaishou_owned_media_hosts(self):
        video_file = Path(__file__).resolve().parents[1] / "geosite"
        video_entries = sources.load_custom_geosite(video_file)["video"]
        video_domains = {domain for _, domain in video_entries}

        self.assertTrue({
            "kuaishou.com",
            "gifshow.com",
            "kwimgs.com",
            "yximgs.com",
            "ksapisrv.com",
            "hongguoduanju.com",
            "novelquickapp.com",
            "kuaikaw.cn",
        }.issubset(video_domains))
        # Do not import the unfiltered BM7 KuaiShou list's random domains.
        self.assertNotIn("00y9334535.com", video_domains)

    def test_video_custom_domains_include_live_and_ott_first_party_hosts(self):
        video_file = Path(__file__).resolve().parents[1] / "geosite"
        video_entries = sources.load_custom_geosite(video_file)["video"]
        video_domains = {domain for _, domain in video_entries}

        self.assertTrue({
            "6.cn",
            "6rooms.com",
            "faceroom.cn",
            "huanpeng.com",
            "yizhibo.net",
            "cibnlive.cn",
            "cibnlive.com",
            "cibnott.net",
            "cibn-intl.com",
            "cibn.cc",
            "cibntv.net",
            "nihaotv.net",
            "cptn.tv",
        }.issubset(video_domains))

    def test_video_custom_domains_include_legacy_video_and_ott_cdns(self):
        video_file = Path(__file__).resolve().parents[1] / "geosite"
        video_entries = sources.load_custom_geosite(video_file)["video"]
        video_domains = {domain for _, domain in video_entries}

        self.assertTrue({
            "56.com",
            "56img.com",
            "56imgs.com",
            "icanvideo.com",
            "v-56.com",
            "ku6.cn",
            "ku6.com",
            "ku6.com.cn",
            "ku6.net",
            "ku6cdn.com",
            "ku6img.com",
            "ku6vms.com",
            "bbtv.cn",
            "bestv.com.cn",
            "bestvcdn.cn",
            "bestvcdn.com",
            "bestvcdn.com.cn",
            "bestvcdn.net",
            "smgbb.cn",
            "wasu.cn",
            "wasu.tv",
            "wasumedia.cn",
            "gitv.cn",
            "gitv.tv",
            "hifuntv.com",
            "hitv.com",
            "hunaniptv.com",
            "hunantv.com",
            "imgo.tv",
        }.issubset(video_domains))

        # CIBN is deliberately curated: do not classify its radio/news group as video.
        self.assertTrue({
            "cri.cn",
            "crinewsradio.cn",
            "chinaradio.cn",
            "chinaradio.com.cn",
            "feedsp.com",
            "weiguan.com",
            "juchang.cn",
        }.isdisjoint(video_domains))

    def test_video_custom_domains_include_video_delivery_and_live_cdns(self):
        video_file = Path(__file__).resolve().parents[1] / "geosite"
        video_entries = sources.load_custom_geosite(video_file)["video"]
        video_domains = {domain for _, domain in video_entries}

        self.assertTrue({
            "bdxigualive.com",
            "bdxiguavod.com",
            "bytevcloudvod.com",
            "huoshanvideo.cn",
            "huoshanvod.com",
            "ixgvideo.com",
            "fanqieopenvod.com",
            "qznovelvod.com",
            "volcvideo.com",
            "volcvod.com",
            "volcfcdnrd.com",
            "volclivesaascdn.com",
            "volcmcdn1.com",
            "dcloudvod.com",
            "dcloudlive.com",
            "tcdnvod.com",
            "tcdnvodbak.com",
            "tlivecdn.com",
            "txlivecdn.com",
            "vcloudvod.com",
            "bytefcdnrd.com",
            "catuscdn.xyz",
        }.issubset(video_domains))
        self.assertIn(
            (constants.T_FULL, "v1d.szbdyd.com"),
            video_entries,
        )

        # Avoid broad shared CDN / PCDN suffixes which are not video-only.
        self.assertTrue({
            "onethingpcs.com",
            "pcdn.xmcdn.com",
            "qcloudcdn.com",
            "cdntips.net",
            "bytecdn.com",
            "volccdn.com",
            "szbdyd.com",
        }.isdisjoint(video_domains))

    def test_video_custom_domains_include_cn_video_sites(self):
        video_file = Path(__file__).resolve().parents[1] / "geosite"
        video_entries = sources.load_custom_geosite(video_file)["video"]
        video_domains = {domain for _, domain in video_entries}

        self.assertTrue({
            "haokan.baidu.com",
            "v.ifeng.com",
            "tv.ifeng.com",
            "v.jstv.com",
            "weishi.qq.com",
            "youku.cdn2-youku.com",
        }.issubset(video_domains))

        # Broad parent domains would capture non-video services; keep these rules scoped.
        self.assertTrue({
            "baidu.com",
            "ifeng.com",
            "jstv.com",
            "qq.com",
            "youku.com",
        }.isdisjoint(video_domains))
        self.assertIn(
            (constants.T_FULL, "youku.cdn2-youku.com"),
            video_entries,
        )

    def test_video_custom_domains_include_netease_ugc_and_heimuer_video_hosts(self):
        video_file = Path(__file__).resolve().parents[1] / "geosite"
        video_entries = sources.load_custom_geosite(video_file)["video"]
        video_domains = {domain for _, domain in video_entries}

        # Only the exact NetEase UGC video host is imported, not its music or parent domains.
        self.assertIn(
            (constants.T_FULL, "netease.ugcvideoss.ourdvs.com"),
            video_entries,
        )

        self.assertIn("heimuer.tv", video_domains)
        self.assertTrue({
            (constants.T_FULL, "json02.heimuer.xyz"),
            (constants.T_FULL, "xml02.heimuer.xyz"),
            (constants.T_FULL, "json.heimuer.xyz"),
            (constants.T_FULL, "xml.heimuer.xyz"),
        }.issubset(set(video_entries)))

        # Do not widen video routing to generic NetEase, cloud, or unverified mirrors.
        self.assertTrue({
            "netease.com",
            "163yun.com",
            "ourdvs.com",
            "heimuer.xyz",
            "ddys.pro",
            "anfuns.org",
            "agedm.org",
            "libvio.cloud",
            "wogg.net",
            "thehanju.com",
            "aliyuncs.com",
            "akamaized.net",
        }.isdisjoint(video_domains))

    def test_video_custom_domains_include_inke_and_huajiao_live_platforms(self):
        video_file = Path(__file__).resolve().parents[1] / "geosite"
        video_entries = sources.load_custom_geosite(video_file)["video"]
        video_domains = {domain for _, domain in video_entries}

        self.assertTrue({
            "inke.com",
            "inke.cn",
            "huajiao.com",
        }.issubset(video_domains))

        # Keep the additions scoped to the live platforms; do not widen to unrelated parents.
        self.assertTrue({
            "com",
            "cn",
            "tv",
        }.isdisjoint(video_domains))

    def test_video_custom_domains_exclude_shared_assets_and_scope_mixed_hosts(self):
        video_file = Path(__file__).resolve().parents[1] / "geosite"
        video_entries = set(sources.load_custom_geosite(video_file)["video"])

        # Broad image/API/hosting/CDN roots must not classify every subdomain as video.
        excluded_suffixes = {
            "byteimg.com",
            "byte008.com",
            "bytednsdoc.com",
            "bytecdn.cn",
            "zijieapi.com",
            "volcgslb.com",
            "vegslb.com",
            "smtcdns.com",
            "bdurl.net",
            "starrydyn.com",
            "sjxydc.com",
            "pstatp.com",
            "byteeffecttos.com",
            "hzcnc.com",
            "smg.cn",
            "smg.sh.cn",
        }
        for domain in excluded_suffixes:
            self.assertNotIn((constants.T_DOMAIN, domain), video_entries, domain)

        # Preserve verified video-file hosts without taking over their parent zones.
        self.assertTrue({
            (constants.T_FULL, "lf6-douyin-ckv-tos.pstatp.com"),
            (constants.T_FULL, "lf3-effectcdn-tos.byteeffecttos.com"),
            (constants.T_FULL, "lf6-effectcdn-tos.byteeffecttos.com"),
        }.issubset(video_entries))

    def test_assets_custom_domains_are_separate_from_video(self):
        geosite_dir = Path(__file__).resolve().parents[1] / "geosite"
        categories = sources.load_custom_geosite(geosite_dir)
        assets = set(categories["assets"])
        video = set(categories["video"])

        self.assertTrue({
            (constants.T_DOMAIN, "byteimg.com"),
            (constants.T_DOMAIN, "bdxiguaimg.com"),
            (constants.T_DOMAIN, "biliimg.com"),
            (constants.T_DOMAIN, "baomitu.com"),
            (constants.T_DOMAIN, "zijieapi.com"),
            (constants.T_DOMAIN, "dcarapi.com"),
        }.issubset(assets))
        self.assertTrue(assets.isdisjoint(video))
        self.assertTrue({
            (constants.T_DOMAIN, "pstatp.com"),
            (constants.T_DOMAIN, "volcgslb.com"),
            (constants.T_DOMAIN, "smg.cn"),
        }.isdisjoint(assets))

    def test_assets_final_artifact_requires_all_resource_groups(self):
        entries = [
            (kind, value, [])
            for _, selectors in constants.ASSETS_REQUIRED_SELECTOR_GROUPS
            for kind, value in selectors[:1]
        ]
        filler = [
            (constants.T_FULL, f"resource-{index}.example", [])
            for index in range(constants.MIN_ASSETS_GEOSITE_ENTRIES)
        ]
        self.assertEqual(
            config.validate_assets_geosite_count({"assets": entries + filler}),
            len(entries) + len(filler),
        )
        self.assertEqual(
            config.validate_assets_geosite_samples({"assets": entries}),
            len(constants.ASSETS_REQUIRED_SELECTOR_GROUPS),
        )

        api_selectors = set(constants.ASSETS_REQUIRED_SELECTOR_GROUPS[-1][1])
        missing_api = [
            entry for entry in entries
            if (entry[0], entry[1]) not in api_selectors
        ]
        with self.assertRaisesRegex(ValueError, "通用 API"):
            config.validate_assets_geosite_samples({"assets": missing_api})

    def test_asset_pipeline_collects_resource_sources_and_excludes_them_from_other_buckets(self):
        from unittest.mock import patch

        captured = {}
        custom_asset = (constants.T_DOMAIN, "manual-resource.example")

        def fake_build_domain_bucket(code, *args, **kwargs):
            captured[code] = {"args": args, **kwargs}
            if code == "merged-assets":
                return list(kwargs.get("extra_domains") or [])
            return []

        source_entries = {
            "MetaCubeX": [],
            "Blackmatrix7": [],
            "GitMetaio/Surfing": [],
            "TG-Twilight/AWAvenue": [],
            "Repository supplements": [],
        }
        with patch.object(
            domain_pipeline,
            "build_domain_bucket_impl",
            side_effect=fake_build_domain_bucket,
        ):
            domain_pipeline.build_domain_pipeline(
                mcx_sites={},
                bm7_clash_dir=Path("."),
                domain_source_entries=source_entries,
                surfing_custom_doms=[],
                surfing_custom_ips=[],
                surfing_webrtc_doms=[],
                surfing_webrtc_ips=[],
                aw_doms=[],
                aw_ips=[],
                asset_extra_domains=[custom_asset],
            )

        asset_bucket = captured["merged-assets"]
        for category in (
            "category-cdn-!cn",
            "category-cdn-cn",
            "category-games-cn",
            "category-games@cn",
            "category-game-platforms-download",
            "category-android-app-download",
        ):
            self.assertIn(category, asset_bucket["args"][0])
        self.assertEqual(
            set(constants.ASSETS_EXTRA_BM7_CATEGORIES),
            set(asset_bucket["args"][1]),
        )
        self.assertIn(custom_asset, asset_bucket["extra_domains"])

        for code in (
            "merged-steam",
            "merged-microsoft",
            "merged-dev-other",
            "merged-games-other",
            "merged-tech-other",
            "merged-overseas",
        ):
            self.assertIn(
                custom_asset,
                captured[code]["excl_domains"],
                f"{code} must not reclaim the assets selector",
            )

    def test_video_pipeline_uses_dedicated_categories_and_keeps_broad_media_in_cn(self):
        from unittest.mock import patch

        captured = {}

        def fake_build_domain_bucket(code, *args, **kwargs):
            captured[code] = {"args": args, **kwargs}
            if code == "merged-assets":
                return list(kwargs.get("extra_domains") or [])
            return []

        source_entries = {
            "MetaCubeX": [],
            "Blackmatrix7": [],
            "GitMetaio/Surfing": [],
            "TG-Twilight/AWAvenue": [],
            "Repository supplements": [],
        }
        with patch.object(
            domain_pipeline,
            "build_domain_bucket_impl",
            side_effect=fake_build_domain_bucket,
        ):
            domain_pipeline.build_domain_pipeline(
                mcx_sites={},
                bm7_clash_dir=Path("."),
                domain_source_entries=source_entries,
                surfing_custom_doms=[],
                surfing_custom_ips=[],
                surfing_webrtc_doms=[],
                surfing_webrtc_ips=[],
                aw_doms=[],
                aw_ips=[],
                asset_extra_domains=[(constants.T_DOMAIN, "pipeline-resource.example")],
            )

        video_bucket = captured["merged-chinamedia"]
        self.assertEqual(video_bucket["args"][0], [])
        self.assertIn("CCTV", video_bucket["args"][1])
        self.assertTrue(
            set(constants.CHINA_VIDEO_EXTRA_BM7_CATEGORIES).issubset(
                set(video_bucket["args"][1])
            )
        )
        self.assertNotIn("ChinaMedia", video_bucket["args"][1])
        self.assertNotIn("category-media-cn", video_bucket["args"][0])

        asset_bucket = captured["merged-assets"]
        self.assertIn("category-cdn-!cn", asset_bucket["args"][0])
        self.assertIn("category-game-platforms-download", asset_bucket["args"][0])
        self.assertIn(
            (constants.T_DOMAIN, "pipeline-resource.example"),
            asset_bucket["extra_domains"],
        )

        # The broad media sources remain in CN and therefore stay direct.
        cn_bucket = captured["merged-cn"]
        self.assertIn("category-media-cn", cn_bucket["args"][0])
        self.assertIn("ChinaMedia", cn_bucket["args"][1])

    def test_video_custom_domains_cover_every_platform_group(self):
        video_file = Path(__file__).resolve().parents[1] / "geosite"
        video_entries = set(sources.load_custom_geosite(video_file)["video"])

        for group, selectors in constants.CHINA_VIDEO_REQUIRED_SELECTOR_GROUPS:
            self.assertTrue(
                any(selector in video_entries for selector in selectors),
                f"video.txt has no selector for {group}",
            )

    def test_video_final_artifact_requires_coverage_for_every_platform_group(self):
        # One canonical selector per group is enough to prove the coverage guard.
        entries = [
            (kind, value, [])
            for kind, value in constants.CHINA_VIDEO_REQUIRED_SELECTORS
        ]
        self.assertEqual(
            config.validate_video_geosite_samples({"video": entries}),
            len(constants.CHINA_VIDEO_REQUIRED_SELECTOR_GROUPS),
        )

        # An alternative selector can satisfy a group when its canonical host is absent.
        alternate_entries = [
            (kind, value, [])
            for _, selectors in constants.CHINA_VIDEO_REQUIRED_SELECTOR_GROUPS
            for kind, value in selectors[1:2]
        ]
        self.assertEqual(
            config.validate_video_geosite_samples({"video": alternate_entries}),
            len(constants.CHINA_VIDEO_REQUIRED_SELECTOR_GROUPS),
        )

        # Removing every CDN sample must fail and identify the missing group.
        cdn_selectors = set(constants.CHINA_VIDEO_REQUIRED_SELECTOR_GROUPS[-1][1])
        without_cdn = [
            entry for entry in entries if (entry[0], entry[1]) not in cdn_selectors
        ]
        with self.assertRaisesRegex(ValueError, "视频 CDN"):
            config.validate_video_geosite_samples({"video": without_cdn})

    def test_video_custom_domains_include_additional_anime_streaming_sites(self):
        video_file = Path(__file__).resolve().parents[1] / "geosite"
        video_entries = sources.load_custom_geosite(video_file)["video"]
        video_domains = {domain for _, domain in video_entries}

        self.assertTrue({
            "mwcy.net",
            "acfuns.net",
            "acg.pekolove.net",
            "gxdm.me",
            "nicohub.cc",
            "clicli.wang",
            "nyafun.net",
            "bgm.girigirilove.com",
            "piliacg.cn",
        }.issubset(video_domains))

        # Keep manga reading and anime catalog/community sites out of video.
        self.assertTrue({
            "1kkk.com",
            "dm5.cn",
            "dm5.com",
            "gmanhua.com",
            "manhuaren.com",
            "bangumi.tv",
        }.isdisjoint(video_domains))

    def test_video_custom_domains_include_acfun_anime_video_domains(self):
        video_file = Path(__file__).resolve().parents[1] / "geosite"
        video_entries = sources.load_custom_geosite(video_file)["video"]
        video_domains = {domain for _, domain in video_entries}

        self.assertTrue({
            "ac.fun",
            "acfun.cn",
            "acfun.net",
            "acfunchina.cn",
            "acfunchina.com",
            "acfunchina.net",
            "aixifan.com",
        }.issubset(video_domains))

        # Anime reading/catalog domains are not video-streaming hosts.
        self.assertTrue({
            "1kkk.com",
            "dm5.cn",
            "dm5.com",
            "gmanhua.com",
            "manhuaren.com",
            "bangumi.tv",
        }.isdisjoint(video_domains))

    def test_video_custom_domains_include_polyv_and_xiaohongshu_video_hosts(self):
        import re

        video_file = Path(__file__).resolve().parents[1] / "geosite"
        video_entries = sources.load_custom_geosite(video_file)["video"]
        video_domains = {domain for _, domain in video_entries}

        self.assertTrue({
            "live.polyv.cn",
            "hls.videocc.net",
            "prtas.videocc.net",
            "rtas.videocc.net",
            "player.polyv.net",
        }.issubset(video_domains))

        regex_rules = [
            domain for kind, domain in video_entries
            if kind == constants.T_REGEX
        ]
        xiaohongshu_video_rule = r"^sns-video-[a-z0-9-]+\.xhscdn\.com$"
        self.assertIn(xiaohongshu_video_rule, regex_rules)
        self.assertTrue(re.fullmatch(xiaohongshu_video_rule, "sns-video-qc.xhscdn.com"))
        self.assertTrue(re.fullmatch(xiaohongshu_video_rule, "sns-video-v27.xhscdn.com"))
        self.assertFalse(re.fullmatch(xiaohongshu_video_rule, "img.xhscdn.com"))
        self.assertFalse(re.fullmatch(xiaohongshu_video_rule, "sns-video-qc.othercdn.com"))

        # Do not classify shared service domains wholesale.
        self.assertTrue({
            "polyv.net",
            "videocc.net",
            "xhscdn.com",
        }.isdisjoint(video_domains))

    def test_format_helpers_are_reexported(self):
        self.assertIs(geo.output_category_code, codec.output_category_code)
        self.assertIs(geo.read_geosite, codec.read_geosite)
        self.assertIs(geo.write_geosite, codec.write_geosite)
        self.assertIs(geo.read_geoip, codec.read_geoip)
        self.assertIs(geo.write_geoip, codec.write_geoip)
        self.assertIs(geo.merge_geosite_categories, codec.merge_geosite_categories)
        self.assertIs(geo.merge_geoip_categories, codec.merge_geoip_categories)
        self.assertIs(geo.append_category_inventory, codec.append_category_inventory)
        self.assertIs(geo.deduplicate_final_geosite_categories, codec.deduplicate_final_geosite_categories)

    def test_final_geosite_deduplication_preserves_category_order_and_totals(self):
        import io
        from contextlib import redirect_stdout

        mapping = {
            "video": [
                (constants.T_DOMAIN, "example.com", []),
                (constants.T_DOMAIN, "example.com", []),
            ],
            "cn": [
                (constants.T_DOMAIN, "example.cn", []),
                (constants.T_DOMAIN, "sub.example.cn", []),
            ],
            "empty": [],
        }
        output = io.StringIO()
        with redirect_stdout(output):
            report, totals = codec.deduplicate_final_geosite_categories(mapping)

        self.assertEqual(mapping["video"], [(constants.T_DOMAIN, "example.com", [])])
        self.assertEqual(mapping["cn"], [(constants.T_DOMAIN, "example.cn", [])])
        self.assertEqual(mapping["empty"], [])
        expected_lines = [
            f"  geosite/{'video':20s}: raw={2:7d} -> exact={1:7d} "
            "(invalid=0, duplicate=1, subsumed=0) -> final=      1",
            f"  geosite/{'cn':20s}: raw={2:7d} -> exact={2:7d} "
            "(invalid=0, duplicate=0, subsumed=1) -> final=      1",
        ]
        self.assertEqual(output.getvalue(), "\n".join(expected_lines) + "\n")
        self.assertEqual(report, [line.strip() for line in expected_lines])
        self.assertEqual(totals, {
            "raw": 4,
            "exact": 3,
            "invalid": 0,
            "duplicate": 1,
            "subsumed": 1,
            "final": 2,
        })

    def test_custom_geodata_loader_preserves_merge_order_and_reports(self):
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch

        existing = [
            (constants.T_DOMAIN, "existing.example"),
            (constants.T_DOMAIN, "duplicate.example"),
        ]
        custom_domains = {
            "video": [
                (constants.T_DOMAIN, "duplicate.example"),
                (constants.T_DOMAIN, "video.example"),
            ],
            "cn": [(constants.T_DOMAIN, "custom-cn.example")],
        }
        custom_geoips = {
            "cn": [(bytes.fromhex("c0000200"), 24)],
        }
        merged_sites = {"video": list(existing)}
        repository_source_entries = [(constants.T_DOMAIN, "repository-existing.example")]
        output = io.StringIO()

        with patch.object(custom, "load_custom_geosite", return_value=custom_domains) as site_loader, patch.object(
            custom, "load_custom_geoip", return_value=custom_geoips
        ) as ip_loader, redirect_stdout(output):
            sites, geoips, report = custom.load_and_merge_custom_geodata(
                Path("honk/geosite"),
                Path("honk/geoip"),
                merged_sites,
                repository_source_entries,
            )

        site_loader.assert_called_once_with(Path("honk/geosite"))
        ip_loader.assert_called_once_with(Path("honk/geoip"))
        self.assertIs(sites, custom_domains)
        self.assertIs(geoips, custom_geoips)
        self.assertEqual(
            merged_sites["video"],
            [
                (constants.T_DOMAIN, "video.example"),
                (constants.T_DOMAIN, "existing.example"),
                (constants.T_DOMAIN, "duplicate.example"),
            ],
        )
        self.assertEqual(
            merged_sites["cn"],
            [(constants.T_DOMAIN, "custom-cn.example")],
        )
        self.assertEqual(
            repository_source_entries,
            [
                (constants.T_DOMAIN, "repository-existing.example"),
                (constants.T_DOMAIN, "duplicate.example"),
                (constants.T_DOMAIN, "video.example"),
                (constants.T_DOMAIN, "custom-cn.example"),
            ],
        )
        expected_lines = [
            f"  geosite/{'video':16s}: raw={4:6d} -> exact={3:6d} "
            f"(subsumed={0:5d}) -> final={3:6d}",
            f"  geosite/{'cn':16s}: raw={1:6d} -> exact={1:6d} "
            f"(subsumed={0:5d}) -> final={1:6d}",
        ]
        self.assertEqual(output.getvalue(), "\n".join(expected_lines) + "\n")
        self.assertEqual(report, [line.strip() for line in expected_lines])

    def test_custom_geodata_loader_is_reexported(self):
        self.assertIs(geo.load_and_merge_custom_geodata, custom.load_and_merge_custom_geodata)

    def test_domain_helpers_are_reexported(self):
        self.assertIs(geo.clean_regex, domains.clean_regex)
        self.assertIs(geo.dedup_domains, domains.dedup_domains)

    def test_network_helpers_are_reexported(self):
        self.assertIs(geo.is_public_net, network.is_public_net)
        self.assertIs(geo.subtract_networks, network.subtract_networks)
        self.assertIs(geo.collapse_cidrs, network.collapse_cidrs)

    def test_ip_bucket_builder_preserves_state_arguments_and_report(self):
        import io
        import ipaddress
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from geodata import ip_buckets

        self.assertIs(geo.build_ip_bucket, ip_buckets.build_ip_bucket)
        state = ip_buckets.IpBucketState({}, [], {})
        packed = [(bytes.fromhex("c0000200"), 24)]
        ipv4 = [ipaddress.ip_network("192.0.2.0/24")]
        ipv6 = [ipaddress.ip_network("2001:db8::/32")]
        stats = {
            "raw_v4": 7,
            "raw_v6": 5,
            "aggregated_v4": 3,
            "aggregated_v6": 4,
            "col_v4": 2,
            "col_v6": 3,
            "dropped": 1,
            "special_excluded": 2,
            "excluded": 4,
        }
        raw_cidrs = ["192.0.2.0/24", "2001:db8::/32"]
        excl_v4 = [ipaddress.ip_network("198.51.100.0/24")]
        excl_v6 = [ipaddress.ip_network("2001:db9::/32")]
        output = io.StringIO()

        with patch.object(
            ip_buckets,
            "collapse_cidrs",
            return_value=(packed, ipv4, ipv6, stats),
        ) as collapser, redirect_stdout(output):
            result = geo.build_ip_bucket(
                "merged-test",
                raw_cidrs,
                public_only=False,
                excl_v4=excl_v4,
                excl_v6=excl_v6,
                state=state,
            )

        collapser.assert_called_once_with(
            raw_cidrs, False, excl_v4, excl_v6
        )
        self.assertEqual(result, (ipv4, ipv6))
        self.assertIs(state.merged_ips["merged-test"], packed)
        self.assertIs(state.ip_bucket_stats["merged-test"], stats)

        expected_line = (
            f"  {geo.output_category_code('merged-test', geoip=True):22s}: "
            "IPv4 7→3→2, IPv6 5→4→3 "
            "(无效/非公网=1, 特殊网段命中=2, 海外冲突命中=4)"
        )
        self.assertEqual(output.getvalue(), expected_line + "\n")
        self.assertEqual(state.ip_report, [expected_line.strip()])


    def test_geosite_finalizer_preserves_protection_order_and_totals(self):
        import io
        from contextlib import redirect_stdout
        from unittest.mock import call, patch

        out_sites = {"cn": [], "geolocation-!cn": []}
        totals = {"final": 100}
        report = []
        protected = {"openai": [(constants.T_DOMAIN, "openai.com")]}
        custom_sites = {"cn": [(constants.T_DOMAIN, "custom.example")]}
        events = []

        def load_excluded():
            events.append("load_excluded")
            return {"disabled"}

        def load_aliases():
            events.append("load_aliases")
            return {"cn-mirror": "cn"}

        def remove_excluded(sites, excluded, aliases):
            events.append("remove_excluded")
            self.assertIs(sites, out_sites)
            self.assertEqual(excluded, {"disabled"})
            self.assertEqual(aliases, {"cn-mirror": "cn"})
            return ["disabled"], 2

        def protect_core(sites, protected_entries):
            events.append("protect_core")
            self.assertIs(protected_entries, protected)
            return 3

        def restore_custom(sites, entries):
            events.append("restore_custom")
            self.assertEqual(entries, custom_sites["cn"])
            return 4

        def protect_not_cn(sites):
            events.append("protect_not_cn")
            return 5

        def load_priority():
            events.append("load_priority")
            return ["private", "lan", "video", "assets", "cn"]

        def apply_priority(sites, priority, aliases):
            events.append("apply_priority")
            self.assertEqual(priority, ["private", "lan", "video", "assets", "cn"])
            self.assertEqual(aliases, {"cn-mirror": "cn"})
            return 6

        output = io.StringIO()
        with patch.object(finalize, "load_effective_excluded_geosite_categories", side_effect=load_excluded), patch.object(
            finalize, "load_geosite_category_aliases", side_effect=load_aliases
        ), patch.object(finalize, "remove_excluded_geosite_categories", side_effect=remove_excluded), patch.object(
            finalize, "protect_core_overseas_geosite", side_effect=protect_core
        ), patch.object(finalize, "preserve_custom_cn_entries", side_effect=restore_custom), patch.object(
            finalize, "protect_geolocation_not_cn", side_effect=protect_not_cn
        ), patch.object(finalize, "load_geosite_category_priority", side_effect=load_priority), patch.object(
            finalize, "apply_geosite_category_priority", side_effect=apply_priority
        ), redirect_stdout(output):
            excluded, priority, removed = finalize.finalize_geosite_categories(
                out_sites, totals, report, protected, custom_sites
            )

        self.assertEqual(events, [
            "load_excluded", "load_aliases", "remove_excluded",
            "protect_core", "restore_custom", "protect_not_cn",
            "load_priority", "apply_priority",
        ])
        self.assertEqual(excluded, {"disabled"})
        self.assertEqual(priority, ["private", "lan", "video", "assets", "cn"])
        self.assertEqual(removed, 6)
        self.assertEqual(totals, {"final": 88})
        self.assertEqual(report, [
            "geosite/cn: core overseas protection removed 3 overlapping entries",
            "geosite/cn: custom priority preserved 4 entries",
            "geosite/geolocation-!cn: CN-first overlap removed 5 entries",
            "geosite priority (private > lan > video > assets > cn): lower categories removed 6 overlapping entries",
        ])
        self.assertEqual(
            output.getvalue(),
            "  GeoSite disabled categories: disabled (2 entries removed)\n",
        )

    def test_geosite_finalizer_skips_custom_cn_when_cn_is_excluded(self):
        from unittest.mock import patch

        with patch.object(finalize, "load_effective_excluded_geosite_categories", return_value={"cn"}), patch.object(
            finalize, "load_geosite_category_aliases", return_value={}
        ), patch.object(
            finalize, "remove_excluded_geosite_categories", return_value=([], 0)
        ), patch.object(
            finalize, "protect_core_overseas_geosite", return_value=0
        ), patch.object(
            finalize, "preserve_custom_cn_entries"
        ) as restore_custom, patch.object(
            finalize, "protect_geolocation_not_cn", return_value=0
        ), patch.object(
            finalize, "load_geosite_category_priority", return_value=["cn"]
        ), patch.object(
            finalize, "apply_geosite_category_priority", return_value=0
        ):
            result = finalize.finalize_geosite_categories(
                {}, {"final": 0}, [], {}, {"cn": [(constants.T_DOMAIN, "custom.example")]}
            )

        restore_custom.assert_not_called()
        self.assertEqual(result, ({"cn"}, ["cn"], 0))

    def test_source_helpers_are_reexported(self):
        from geodata import sources
        self.assertIs(geo.parse_rule_text, sources.parse_rule_text)
        self.assertIs(geo.load_bm7_category, sources.load_bm7_category)
        self.assertIs(geo.collect_bucket, sources.collect_bucket)
        self.assertIs(geo.load_mcx_site, sources.load_mcx_site)
        self.assertIs(geo.load_mcx_ip, sources.load_mcx_ip)
        self.assertIs(geo.load_custom_geosite, sources.load_custom_geosite)
        self.assertIs(geo.load_custom_geoip, sources.load_custom_geoip)
        self.assertIs(geo.read_ipinfo_lite_cn, sources.read_ipinfo_lite_cn)
        self.assertIs(geo.load_bm7_category_cached, sources.load_bm7_category_cached)
        self.assertIs(geo.read_cidr_file, sources.read_cidr_file)
        self.assertIs(geo.load_supplemental_rules, sources.load_supplemental_rules)

    def test_cn_ip_source_loader_preserves_seven_source_order_and_merge_inputs(self):
        from unittest.mock import call, patch

        self.assertIs(geo.load_cn_ip_sources, sources.load_cn_ip_sources)

        bm7_cache = {}
        mcx_ips = {"CN": []}
        bm7_bucket_ips = {
            "merged-cn": ["bucket-cn"],
            "merged-chinamedia": ["bucket-media"],
            "merged-bilibili": ["bucket-bilibili"],
            "merged-cn-mirror": ["bucket-mirror"],
        }
        source_domains = []
        cidr_files = {
            Path("hackl0us.txt"): ["hackl0us"],
            Path("shelby-v4.txt"): ["shelby-v4"],
            Path("shelby-v6.txt"): ["shelby-v6"],
            Path("clang-v6.txt"): ["clang-v6"],
        }

        with patch.object(sources, "read_ipinfo_lite_cn", return_value=["ipinfo"]) as ipinfo, patch.object(
            sources,
            "load_bm7_category_cached",
            return_value=([], ["bm7-chinaips"]),
        ) as bm7_loader, patch.object(
            sources, "load_mcx_ip", return_value=["mcx-cn"]
        ) as mcx_loader, patch.object(
            sources, "read_cidr_file", side_effect=cidr_files.__getitem__
        ) as cidr_reader:
            result = sources.load_cn_ip_sources(
                None,
                bm7_cache,
                Path("bm7"),
                mcx_ips,
                bm7_bucket_ips,
                source_domains,
                Path("hackl0us.txt"),
                Path("shelby-v4.txt"),
                Path("shelby-v6.txt"),
                Path("clang-v6.txt"),
            )

        ipinfo.assert_called_once_with(None)
        bm7_loader.assert_called_once_with(
            bm7_cache, Path("bm7"), "ChinaIPs", source_domains
        )
        mcx_loader.assert_called_once_with(mcx_ips, "CN")
        cidr_reader.assert_has_calls([
            call(Path("hackl0us.txt")),
            call(Path("shelby-v4.txt")),
            call(Path("shelby-v6.txt")),
            call(Path("clang-v6.txt")),
        ])
        self.assertEqual(result.source_entries, {
            "MetaCubeX": ["mcx-cn"],
            "Blackmatrix7": [
                "bm7-chinaips", "bucket-cn", "bucket-media",
                "bucket-bilibili", "bucket-mirror",
            ],
            "Hackl0us/GeoIP2-CN": ["hackl0us"],
            "ispip.clang.cn": ["clang-v6"],
            "X-Shelby IPv4": ["shelby-v4"],
            "X-Shelby IPv6": ["shelby-v6"],
            "IPinfo Lite": ["ipinfo"],
        })
        self.assertEqual(result.raw_cidrs, [
            "mcx-cn",
            "hackl0us",
            "shelby-v4",
            "shelby-v6",
            "clang-v6",
            "ipinfo",
            "bm7-chinaips",
            "bucket-cn",
            "bucket-media",
            "bucket-bilibili",
            "bucket-mirror",
        ])
        self.assertEqual(result.ipinfo_cn_cidrs, ["ipinfo"])
        self.assertEqual(result.hackl0us_cn_cidrs, ["hackl0us"])
        self.assertEqual(result.shelby_cn_v4_cidrs, ["shelby-v4"])
        self.assertEqual(result.shelby_cn_v6_cidrs, ["shelby-v6"])
        self.assertEqual(result.clang_cn_v6_cidrs, ["clang-v6"])

    def test_load_supplemental_rules_preserves_order_and_custom_domain(self):
        import tempfile
        from unittest.mock import call, patch
        from geodata import sources

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            surfing_dir = root / "surfing"
            custom_file = surfing_dir / "box_bll/clash/etc/自定义规则.list"
            webrtc_file = surfing_dir / "box_bll/clash/rules/WebRTC.list"
            awavenue_file = root / "awavenue.yaml"
            custom_file.parent.mkdir(parents=True)
            webrtc_file.parent.mkdir(parents=True)
            custom_file.write_text("custom rules", encoding="utf-8")
            webrtc_file.write_text("webrtc rules", encoding="utf-8")
            awavenue_file.write_text("awavenue rules", encoding="utf-8")

            custom_domains = [(constants.T_DOMAIN, "custom.example")]
            custom_cidrs = ["192.0.2.0/24"]
            webrtc_domains = [(constants.T_DOMAIN, "stun.example")]
            webrtc_cidrs = ["198.51.100.0/24"]
            awavenue_domains = [(constants.T_DOMAIN, "ads.example")]
            awavenue_cidrs = ["203.0.113.0/24"]

            with patch.object(
                sources,
                "parse_rule_text",
                side_effect=[
                    (custom_domains, custom_cidrs),
                    (webrtc_domains, webrtc_cidrs),
                    (awavenue_domains, awavenue_cidrs),
                ],
            ) as parser:
                result = geo.load_supplemental_rules(surfing_dir, awavenue_file)

            self.assertEqual(
                parser.call_args_list,
                [
                    call("custom rules", "classical"),
                    call("webrtc rules", "classical"),
                    call("awavenue rules", "domain"),
                ],
            )
            self.assertEqual(
                result,
                (
                    [(constants.T_DOMAIN, "custom.example"), (constants.T_DOMAIN, "io.mi.com")],
                    custom_cidrs,
                    webrtc_domains,
                    webrtc_cidrs,
                    awavenue_domains,
                    awavenue_cidrs,
                ),
            )

    def test_collect_bucket_preserves_source_order_and_statistics(self):
        from unittest.mock import patch
        from geodata import sources

        mcx_sites = {"ONE": [], "TWO": []}
        cache = {}
        bm7_source_entries = []
        repository_source_entries = []
        mcx_one = [(1, "one.example")]
        mcx_two = [(1, "two.example")]
        bm7_domains = [(1, "bm7.example")]
        bm7_cidrs = ["192.0.2.0/24"]
        extras = [(1, "extra.example")]
        extra_cidrs = ["198.51.100.0/24"]

        with patch.object(
            sources, "load_mcx_site", side_effect=[mcx_one, mcx_two]
        ) as mcx_loader, patch.object(
            sources,
            "load_bm7_category_cached",
            return_value=(bm7_domains, bm7_cidrs),
        ) as bm7_loader:
            domains, cidrs = geo.collect_bucket(
                mcx_sites,
                ["ONE", "TWO"],
                ["Category"],
                cache,
                Path("bm7"),
                bm7_source_entries,
                extras,
                extra_cidrs,
                repository_source_entries,
            )

        self.assertEqual(
            domains,
            mcx_one + mcx_two + bm7_domains + extras,
        )
        self.assertEqual(cidrs, bm7_cidrs + extra_cidrs)
        self.assertEqual(repository_source_entries, extras)
        mcx_loader.assert_any_call(mcx_sites, "ONE")
        mcx_loader.assert_any_call(mcx_sites, "TWO")
        bm7_loader.assert_called_once_with(
            cache, Path("bm7"), "Category", bm7_source_entries
        )

    def test_bm7_cache_loads_category_once_and_counts_domains_once(self):
        from unittest.mock import patch
        from geodata import sources

        cache = {}
        source_entries = []
        expected = ([(1, "example.com")], ["192.0.2.0/24"])
        root = Path("bm7")

        with patch.object(sources, "load_bm7_category", return_value=expected) as loader:
            first = geo.load_bm7_category_cached(cache, root, "ChinaIPs", source_entries)
            second = geo.load_bm7_category_cached(cache, root, "ChinaIPs", source_entries)

        loader.assert_called_once_with(root, "ChinaIPs")
        self.assertIs(first, expected)
        self.assertIs(second, expected)
        self.assertEqual(source_entries, expected[0])

    def test_read_cidr_file_uses_shared_rule_parser(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.txt"
            path.write_text(
                "DOMAIN-SUFFIX,example.com\n"
                "IP-CIDR,192.0.2.0/24,no-resolve\n"
                "IP-CIDR6,2001:db8::/32,no-resolve\n",
                encoding="utf-8",
            )
            self.assertEqual(
                geo.read_cidr_file(path),
                ["192.0.2.0/24", "2001:db8::/32"],
            )

    def test_build_domain_bucket_is_reexported(self):
        self.assertIs(geo.build_domain_bucket, buckets.build_domain_bucket)

    def test_build_domain_bucket_preserves_shared_state_and_report(self):
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch

        context = buckets.DomainBucketContext(
            mcx_sites={"BASE": []},
            bm7_cache={},
            bm7_clash_dir=Path("bm7"),
            domain_source_entries={
                "Blackmatrix7": [(1, "bm7-source.example")],
                "Custom source": [(1, "placeholder.example")],
            },
        )
        state = buckets.DomainBucketState(
            merged_sites={},
            bm7_bucket_ips={},
            domain_report=[],
            domain_bucket_stats={},
        )
        raw_domains = [(1, "raw.example")]
        deduped = [(1, "final.example")]
        cidrs = ["192.0.2.0/24"]
        extras = [(1, "extra.example")]
        extra_cidrs = ["198.51.100.0/24"]
        exclusions = {(1, "excluded.example")}
        exclusion_trie = object()
        stats = {
            "raw": 10,
            "exact": 8,
            "excluded": 2,
            "subsumed": 3,
            "final": 5,
        }
        output = io.StringIO()

        with patch.object(
            buckets, "collect_bucket", return_value=(raw_domains, cidrs)
        ) as collector, patch.object(
            buckets, "dedup_domains", return_value=(deduped, stats)
        ) as deduper, redirect_stdout(output):
            result = geo.build_domain_bucket(
                "merged-test",
                ["BASE"],
                ["Example"],
                extra_domains=extras,
                extra_cidrs=extra_cidrs,
                excl_domains=exclusions,
                excl_trie=exclusion_trie,
                exclusion_label="allow",
                extra_domain_source="Custom source",
                context=context,
                state=state,
            )

        self.assertIs(result, deduped)
        collector.assert_called_once_with(
            context.mcx_sites,
            ["BASE"],
            ["Example"],
            context.bm7_cache,
            context.bm7_clash_dir,
            context.domain_source_entries["Blackmatrix7"],
            extras,
            extra_cidrs,
            context.domain_source_entries["Custom source"],
        )
        deduper.assert_called_once_with(raw_domains, exclusions, exclusion_trie)
        self.assertIs(state.merged_sites["merged-test"], deduped)
        self.assertEqual(state.bm7_bucket_ips["merged-test"], cidrs)
        self.assertIs(state.domain_bucket_stats["merged-test"], stats)

        display_code = geo.output_category_code("merged-test")
        expected_line = (
            f"  {display_code:22s}: raw={10:6d} -> exact={8:6d} "
            f"(allow=2, subsumed={3:5d}) -> final={5:6d}"
        )
        self.assertEqual(output.getvalue(), expected_line + "\n")
        self.assertEqual(state.domain_report, [expected_line.strip()])

    def test_build_domain_bucket_skips_unused_extra_source_lookup(self):
        from unittest.mock import patch

        context = buckets.DomainBucketContext(
            mcx_sites={},
            bm7_cache={},
            bm7_clash_dir=Path("bm7"),
            domain_source_entries={"Blackmatrix7": []},
        )
        state = buckets.DomainBucketState({}, {}, [], {})
        stats = {"raw": 0, "exact": 0, "excluded": 0, "subsumed": 0, "final": 0}

        with patch.object(
            buckets, "collect_bucket", return_value=([], [])
        ) as collector, patch.object(
            buckets, "dedup_domains", return_value=([], stats)
        ):
            geo.build_domain_bucket(
                "empty",
                [],
                [],
                extra_domain_source="missing source",
                context=context,
                state=state,
            )

        self.assertIsNone(collector.call_args.args[-1])
        self.assertNotIn("empty", state.bm7_bucket_ips)
        self.assertEqual(state.domain_report, [
            (
                f"  {geo.output_category_code('empty'):22s}: raw={0:6d} -> exact={0:6d} "
                f"(excl=0, subsumed={0:5d}) -> final={0:6d}"
            ).strip()
        ])

    def test_config_helpers_are_reexported(self):
        from geodata import config
        self.assertIs(geo.get_config_value, config.get_config_value)
        self.assertIs(geo.load_geosite_category_priority, config.load_geosite_category_priority)
        self.assertIs(geo.load_geosite_category_aliases, config.load_geosite_category_aliases)
        self.assertIs(geo.load_effective_excluded_geosite_categories, config.load_effective_excluded_geosite_categories)
        self.assertIs(geo.remove_excluded_geoip_categories, config.remove_excluded_geoip_categories)
        self.assertIs(geo.validate_cn_geoip_count, config.validate_cn_geoip_count)

    def test_protection_helpers_are_reexported(self):
        from geodata import protection
        self.assertIs(geo.build_trie_from_entries, protection.build_trie_from_entries)
        self.assertIs(geo.build_core_overseas_protection, protection.build_core_overseas_protection)
        self.assertIs(geo.protect_core_overseas_geosite, protection.protect_core_overseas_geosite)
        self.assertIs(geo.protect_geolocation_not_cn, protection.protect_geolocation_not_cn)
        self.assertIs(geo.protect_core_overseas_geoip, protection.protect_core_overseas_geoip)
        self.assertIs(geo.apply_geosite_category_priority, protection.apply_geosite_category_priority)

    def test_default_config_path_matches_honk_config(self):
        from geodata import config
        self.assertEqual(
            config._default_config_path(),
            Path(__file__).resolve().parents[1] / "config.json",
        )

    def test_reporting_helpers_are_reexported(self):
        self.assertIs(geo.build_source_contribution_report, reporting.build_source_contribution_report)
        self.assertIs(geo.build_source_contribution_data, reporting.build_source_contribution_data)

    def test_source_contribution_data_uses_sorted_union_and_raw_counts(self):
        data = geo.build_source_contribution_data(
            {
                "B": [(1, "b.example"), (1, "b2.example")],
                "A": [(1, "a.example")],
            },
            {
                "B": ["192.0.2.0/24"],
                "C": ["2001:db8::/32", "2001:db8:1::/48"],
            },
        )
        self.assertEqual(data, {
            "schema_version": 1,
            "sources": {
                "A": {
                    "domain_entries": 1,
                    "cn_geoip_cidrs": 0,
                    "total_entries": 1,
                },
                "B": {
                    "domain_entries": 2,
                    "cn_geoip_cidrs": 1,
                    "total_entries": 3,
                },
                "C": {
                    "domain_entries": 0,
                    "cn_geoip_cidrs": 2,
                    "total_entries": 2,
                },
            },
        })
        self.assertEqual(list(data["sources"]), ["A", "B", "C"])

    def test_source_contribution_report_preserves_sorted_raw_counts(self):
        report = geo.build_source_contribution_report(
            {"B": [(1, "b.example"), (1, "b2.example")], "A": [(1, "a.example")]},
            {"C": ["2001:db8::/32"], "B": ["192.0.2.0/24"]},
        )
        self.assertEqual(report, [
            "【来源贡献统计】",
            "域名规则：",
            "  A：1",
            "  B：2",
            "中国 IP 网段：",
            "  B：1",
            "  C：1",
        ])

    def test_public_constants_are_reexported(self):
        self.assertEqual(geo.T_DOMAIN, constants.T_DOMAIN)
        self.assertEqual(geo.T_FULL, constants.T_FULL)
        self.assertEqual(geo.GEOSITE_CATEGORY_PRIORITY, constants.GEOSITE_CATEGORY_PRIORITY)
        self.assertEqual(geo.MIN_CN_GEOSITE_ENTRIES, constants.MIN_CN_GEOSITE_ENTRIES)
        self.assertEqual(geo.MIN_CN_GEOIP_ENTRIES, constants.MIN_CN_GEOIP_ENTRIES)


    def test_native_build_report_writer_preserves_build_files_and_inventory(self):
        import io
        import json
        import tempfile
        from contextlib import redirect_stdout
        from unittest.mock import patch

        self.assertIs(geo.write_native_build_reports, build_reports.write_native_build_reports)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_txt = root / "BUILD.txt"
            out_geosite = root / "geosite.dat"
            out_geoip = root / "geoip.dat"
            out_geosite.write_bytes(b"geo")
            out_geoip.write_bytes(b"ip")

            domain_sources = {
                "B": [(constants.T_DOMAIN, "b.example")],
                "A": [
                    (constants.T_DOMAIN, "a.example"),
                    (constants.T_DOMAIN, "a2.example"),
                ],
            }
            cidr_sources = {
                "C": ["2001:db8::/32", "2001:db8:1::/48"],
                "A": ["192.0.2.0/24"],
            }
            output = io.StringIO()

            with patch.object(build_reports, "append_category_inventory") as inventory, redirect_stdout(output):
                build_reports.write_native_build_reports(
                    build_txt=build_txt,
                    out_geosite=out_geosite,
                    out_geoip=out_geoip,
                    out_sites={"cn": ["a", "b"], "video": ["c"]},
                    out_ips={"cn": [("packed", 24)], "private": [("packed", 16)]},
                    source_report=["MetaCubeX：geosite 1 条，geoip 1 条"],
                    domain_source_entries=domain_sources,
                    cn_ip_source_entries=cidr_sources,
                    domain_bucket_stats={
                        "cn": {
                            "raw": 10, "exact": 8, "excluded": 1,
                            "subsumed": 2, "final": 5,
                        },
                    },
                    final_geosite_totals={
                        "raw": 6, "exact": 4, "invalid": 1,
                        "duplicate": 1, "subsumed": 1, "final": 3,
                    },
                    ip_bucket_stats={
                        "CN": {
                            "raw_v4": 5, "aggregated_v4": 4, "col_v4": 3,
                            "raw_v6": 6, "aggregated_v6": 5, "col_v6": 4,
                        },
                    },
                    priority_categories=["private", "lan", "video", "assets", "cn"],
                    excluded_geosite_categories={"test", "ads"},
                    excluded_geoip_categories={"test-ip"},
                    priority_overlap_removed=3,
                    final_geoip_protection_stats={
                        "first": {"adjusted": 2},
                        "second": {"adjusted": 1},
                    },
                )

            data = json.loads((root / "BUILD.json").read_text(encoding="utf-8"))
            self.assertEqual(data, {
                "schema_version": 1,
                "sources": {
                    "A": {"domain_entries": 2, "cn_geoip_cidrs": 1, "total_entries": 3},
                    "B": {"domain_entries": 1, "cn_geoip_cidrs": 0, "total_entries": 1},
                    "C": {"domain_entries": 0, "cn_geoip_cidrs": 2, "total_entries": 2},
                },
            })

            lines = build_txt.read_text(encoding="utf-8").splitlines()
            self.assertTrue(lines[0].startswith("构建时间："))
            self.assertEqual(lines[1:6], [
                "构建模式：原生规则融合",
                "",
                "【数据文件】",
                "geosite.dat：2 个分类，3 条规则，3 字节",
                "geoip.dat：2 个分类，2 条网段，2 字节",
            ])
            self.assertIn("域名：输入 10 条，精确去重后 8 条，排除 1 条，后缀覆盖 2 条，最终 5 条", lines)
            self.assertIn("GeoSite 最终清理：无效 1 条，重复 1 条，后缀覆盖 1 条", lines)
            self.assertIn("GeoIP：最终保留 2 条网段", lines)
            self.assertIn(
                "中国 GeoIP 融合：IPv4 有效输入 5 → 聚合后 4 → 最终 3；IPv6 有效输入 6 → 聚合后 5 → 最终 4",
                lines,
            )
            self.assertIn(
                "GeoSite 优先级：private > lan > video > assets > cn > 其他，移除 3 条低优先级重叠规则",
                lines,
            )
            self.assertIn("GeoSite 排除分类：ads, test", lines)
            self.assertIn("GeoIP 排除分类：test-ip", lines)
            self.assertIn("GeoIP 大陆网段保护调整：3 个网段", lines)
            self.assertIn("  A：2", lines)
            self.assertIn("  C：2", lines)
            self.assertEqual(output.getvalue().count("来源贡献统计耗时："), 1)

            inventory.assert_called_once_with(
                build_txt,
                out_geosite,
                out_geoip,
                geosite_counts={"cn": 2, "video": 1},
                geoip_counts={"cn": 1, "private": 1},
            )

    def test_native_build_report_writer_skips_disabled_text_report(self):
        from unittest.mock import patch

        with patch.object(build_reports.time, "perf_counter") as timer:
            build_reports.write_native_build_reports(
                None, Path("geosite.dat"), Path("geoip.dat"), {}, {}, [],
                {}, {}, {}, {}, {}, [], set(), set(), 0, {},
            )
        timer.assert_not_called()



class GeodataPipelineOrchestrationTests(unittest.TestCase):
    def test_domain_pipeline_preserves_semantic_bucket_order_and_protection_inputs(self):
        from unittest.mock import patch
        from geodata import domain_pipeline

        calls = []

        def fake_bucket(
            code, mcx_codes, bm7_cats, extra_domains=None, extra_cidrs=None,
            excl_domains=None, excl_trie=None, exclusion_label=None,
            extra_domain_source=None, *, context, state,
        ):
            calls.append({
                "code": code,
                "mcx_codes": list(mcx_codes),
                "bm7_cats": list(bm7_cats),
                "extra_domains": list(extra_domains or []),
                "excl_domains": set(excl_domains or []),
                "excl_trie": excl_trie,
            })
            entries = (
                list(extra_domains or [])
                if code == "surfing-direct"
                else [(constants.T_DOMAIN, f"{code}.example")]
            )
            state.merged_sites[code] = entries
            state.domain_bucket_stats[code] = {
                "raw": 1, "exact": 1, "excluded": 0, "subsumed": 0, "final": 1,
            }
            state.domain_report.append(code)
            return entries

        sources = {
            "Blackmatrix7": [],
            "GitMetaio/Surfing": [],
            "TG-Twilight/AWAvenue": [],
            "Repository supplements": [],
            "MetaCubeX": [],
        }
        with patch.object(domain_pipeline, "build_domain_bucket_impl", side_effect=fake_bucket):
            result = domain_pipeline.build_domain_pipeline(
                mcx_sites={},
                bm7_clash_dir=Path("bm7"),
                domain_source_entries=sources,
                surfing_custom_doms=[(constants.T_DOMAIN, "allow.example")],
                surfing_custom_ips=["192.0.2.0/24"],
                surfing_webrtc_doms=[(constants.T_DOMAIN, "stun.example")],
                surfing_webrtc_ips=[],
                aw_doms=[(constants.T_DOMAIN, "ads.example")],
                aw_ips=[],
            )

        expected_order = [
            "merged-lan", "surfing-direct", "merged-cn-mirror", "merged-ads",
            "merged-webrtc", "merged-bilibili", "merged-douyin",
            "merged-xiaohongshu", "merged-chinamedia", "merged-assets", "merged-openai",
            "merged-ai", "merged-github", "merged-emby", "merged-ehentai",
            "merged-pixiv", "merged-discord", "merged-tiktok", "merged-twitter",
            "merged-telegram", "merged-googlefcm", "merged-youtube",
            "merged-google", "merged-instagram", "merged-netflix",
            "merged-spotify", "merged-steam", "merged-apple", "merged-microsoft",
            "merged-facebook", "merged-pikpak", "merged-asianmedia",
            "merged-media-other", "merged-dev-other", "merged-social-other",
            "merged-games-other", "merged-tech-other", "merged-cn", "merged-overseas",
        ]
        self.assertEqual([item["code"] for item in calls], expected_order)
        video_call = next(item for item in calls if item["code"] == "merged-chinamedia")
        self.assertEqual(video_call["mcx_codes"], [])
        self.assertIn("CCTV", video_call["bm7_cats"])
        self.assertNotIn("ChinaMedia", video_call["bm7_cats"])
        self.assertIn("CETV", video_call["bm7_cats"])
        self.assertIn("Funshion", video_call["bm7_cats"])
        self.assertIn("Ku6", video_call["bm7_cats"])
        self.assertIn("56", video_call["bm7_cats"])
        self.assertIn("YiZhiBo", video_call["bm7_cats"])
        self.assertIn("zhanqi", video_call["bm7_cats"])
        self.assertNotIn("KuaiShou", video_call["bm7_cats"])
        self.assertNotIn("CIBN", video_call["bm7_cats"])
        self.assertNotIn("Tencent", video_call["bm7_cats"])
        self.assertNotIn("Sohu", video_call["bm7_cats"])
        self.assertNotIn("IPTVMainland", video_call["bm7_cats"])
        cn_call = next(item for item in calls if item["code"] == "merged-cn")
        self.assertIn("category-media-cn", cn_call["mcx_codes"])
        self.assertIn("ChinaMedia", cn_call["bm7_cats"])
        assets_call = next(item for item in calls if item["code"] == "merged-assets")
        self.assertIn("category-games-cn", assets_call["mcx_codes"])
        self.assertIn("category-games@cn", assets_call["mcx_codes"])
        games_other_call = next(item for item in calls if item["code"] == "merged-games-other")
        self.assertIn(
            (constants.T_DOMAIN, "merged-assets.example"),
            games_other_call["excl_domains"],
            "domestic game domains already classified as assets must not be reclaimed by games-other",
        )
        self.assertEqual(list(result.merged_sites), expected_order)
        self.assertEqual(result.domain_report, expected_order)
        self.assertEqual(len(result.domain_bucket_stats), len(expected_order))
        self.assertEqual(result.protected_core_overseas_entries, [
            (constants.T_DOMAIN, f"{category_bucket}.example")
            for category_bucket in (
                "merged-openai", "merged-ai", "merged-github", "merged-ehentai",
                "merged-pixiv", "merged-discord", "merged-tiktok", "merged-twitter",
                "merged-telegram", "merged-youtube", "merged-google",
                "merged-googlefcm", "merged-instagram", "merged-netflix",
                "merged-spotify", "merged-facebook", "merged-pikpak",
                "merged-steam", "merged-apple", "merged-microsoft",
            )
        ] + list(domain_pipeline.CORE_OVERSEAS_PROTECT_EXTRA_DOMAINS))
        ads_call = next(item for item in calls if item["code"] == "merged-ads")
        self.assertIn((constants.T_DOMAIN, "allow.example"), ads_call["excl_domains"])
        self.assertTrue(ads_call["excl_trie"] is not None)
        overseas_call = calls[-1]
        self.assertEqual(overseas_call["code"], "merged-overseas")
        self.assertTrue(overseas_call["excl_trie"] is not None)
        self.assertEqual(result.bm7_cache, {})

    def test_ip_pipeline_preserves_service_first_cn_seven_source_and_overseas_order(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from geodata import ip_pipeline

        calls = []
        source_data = SimpleNamespace(
            ipinfo_cn_cidrs=["ipinfo"],
            hackl0us_cn_cidrs=["hackl0us"],
            shelby_cn_v4_cidrs=["shelby-v4"],
            shelby_cn_v6_cidrs=["shelby-v6"],
            clang_cn_v6_cidrs=["clang-v6"],
            source_entries={"IPinfo Lite": ["ipinfo"]},
            raw_cidrs=["cn-raw"],
        )

        def fake_bucket(code, raw_cidrs, public_only=True, excl_v4=None, excl_v6=None, *, state):
            calls.append((code, list(raw_cidrs), public_only, excl_v4, excl_v6))
            state.merged_ips[code] = []
            state.ip_bucket_stats[code] = {}
            return [], []

        bm7_cache = {}
        bm7_bucket_ips = {}
        domain_sources = {"Blackmatrix7": []}
        expected_cn_call = (
            None, bm7_cache, Path("bm7"), {}, bm7_bucket_ips, domain_sources["Blackmatrix7"],
            Path("hackl0us"), Path("shelby-v4"), Path("shelby-v6"), Path("clang-v6"),
        )
        with patch.object(ip_pipeline, "build_ip_bucket_impl", side_effect=fake_bucket), patch.object(
            ip_pipeline, "load_cn_ip_sources", return_value=source_data
        ) as load_sources:
            result = ip_pipeline.build_ip_pipeline(
                mcx_ips={},
                bm7_bucket_ips=bm7_bucket_ips,
                bm7_cache=bm7_cache,
                bm7_clash_dir=Path("bm7"),
                domain_source_entries=domain_sources,
                ipinfo_lite_csv=None,
                hackl0us_cn=Path("hackl0us"),
                shelby_cn_v4=Path("shelby-v4"),
                shelby_cn_v6=Path("shelby-v6"),
                clang_cn_v6=Path("clang-v6"),
            )

        load_sources.assert_called_once_with(*expected_cn_call)
        self.assertEqual([item[0] for item in calls], [
            "merged-telegram-ip", "merged-twitter-ip", "merged-openai-ip",
            "merged-ai-ip", "merged-youtube-ip", "merged-googlefcm-ip",
            "merged-google-ip", "merged-netflix-ip", "merged-spotify-ip",
            "merged-facebook-ip", "merged-apple-ip", "merged-ehentai-ip",
            "merged-asianmedia-ip", "merged-bilibili-ip", "merged-lan-ip",
            "merged-webrtc-ip", "merged-ads-ip", "CN", "merged-overseas-ip",
        ])
        self.assertTrue(calls[14][2] is False)
        self.assertTrue(calls[17][2] is True)
        self.assertTrue(calls[18][2] is True)
        self.assertEqual(result.merged_ips, {
            "merged-telegram-ip": [], "merged-twitter-ip": [], "merged-openai-ip": [],
            "merged-ai-ip": [], "merged-youtube-ip": [], "merged-googlefcm-ip": [],
            "merged-google-ip": [], "merged-netflix-ip": [], "merged-spotify-ip": [],
            "merged-facebook-ip": [], "merged-apple-ip": [], "merged-ehentai-ip": [],
            "merged-asianmedia-ip": [], "merged-bilibili-ip": [], "merged-lan-ip": [],
            "merged-webrtc-ip": [], "merged-ads-ip": [], "CN": [],
            "cn-v4": [], "cn-v6": [], "merged-overseas-ip": [],
        })
        self.assertIs(result.cn_ip_source_entries, source_data.source_entries)
        self.assertEqual(result.ipinfo_cn_cidrs, ["ipinfo"])
        self.assertEqual(result.hackl0us_cn_cidrs, ["hackl0us"])
        self.assertEqual(result.shelby_cn_v4_cidrs, ["shelby-v4"])
        self.assertEqual(result.shelby_cn_v6_cidrs, ["shelby-v6"])
        self.assertEqual(result.clang_cn_v6_cidrs, ["clang-v6"])

if __name__ == "__main__":
    unittest.main()
