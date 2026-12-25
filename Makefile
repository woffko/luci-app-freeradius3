# SPDX-License-Identifier: Apache-2.0

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-freeradius3
PKG_VERSION:=0.4.2
PKG_RELEASE:=1

LUCI_TITLE:=LuCI support for FreeRADIUS3
LUCI_DESCRIPTION:=Manage the local FreeRADIUS 3 server for 802.1X (clients, users, certificates, sessions, logs)
LUCI_DEPENDS:=+luci-base +freeradius3-default +rpcd-mod-ucode +openssl-util
LUCI_MAINTAINER:=leatish
LUCI_URL:=https://github.com/leatish/luci-app-freeradius3

PKG_LICENSE:=Apache-2.0

define Package/luci-app-freeradius3/conffiles
/etc/config/freeradius3
endef

define Package/luci-app-freeradius3/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	[ -x /etc/init.d/freeradius3-luci ] && /etc/init.d/freeradius3-luci enable
	[ -x /etc/init.d/freeradius3-luci ] && /etc/init.d/freeradius3-luci start
	chmod 600 /etc/config/freeradius3 2>/dev/null
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd restart 2>/dev/null || /etc/init.d/rpcd reload 2>/dev/null
}
exit 0
endef

define Package/luci-app-freeradius3/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	[ -x /etc/init.d/freeradius3-luci ] && /etc/init.d/freeradius3-luci stop 2>/dev/null
	/etc/init.d/freeradius3-luci disable 2>/dev/null
	rm -f /etc/rc.d/S49freeradius3-luci /etc/rc.d/K49freeradius3-luci
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd restart 2>/dev/null || /etc/init.d/rpcd reload 2>/dev/null
}
exit 0
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
