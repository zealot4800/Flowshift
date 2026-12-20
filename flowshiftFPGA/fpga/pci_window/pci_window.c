// SPDX-License-Identifier: GPL-2.0
/*
 * Rescan the Alveo's PCIe slot with the root port's address windows
 * re-sized for the design now in the FPGA, not the one the BIOS saw at boot.
 *
 * The BIOS sizes the root port for the image in the card's flash (the XRT
 * platform, whose registers are all prefetchable), so the root port gets no
 * ordinary memory window. OpenNIC's registers need one, and on this machine the
 * kernel's sysfs rescans never create it: the registers stay unassigned and
 * onic fails to probe. Something also re-adds the card on its own as soon as
 * its link comes back after programming, before the windows can be fixed, so
 * this removes whatever is on the bus first. load-bitstream loads this after
 * programming and unloads it straight away; the windows last until reboot.
 */
#include <linux/module.h>
#include <linux/pci.h>

static char *port = "0000:00:01.0";
module_param(port, charp, 0444);
MODULE_PARM_DESC(port, "PCIe root port the card sits behind");

static int __init pci_window_init(void)
{
	unsigned int domain, busnr, slot, fn;
	struct pci_dev *bridge, *dev;
	struct pci_bus *bus;
	int ret = 0;

	if (sscanf(port, "%x:%x:%x.%x", &domain, &busnr, &slot, &fn) != 4)
		return -EINVAL;
	bridge = pci_get_domain_bus_and_slot(domain, busnr, PCI_DEVFN(slot, fn));
	if (!bridge)
		return -ENODEV;
	bus = bridge->subordinate;
	if (!bus) {
		pci_dev_put(bridge);
		return -ENODEV;
	}

	for (fn = 8; fn-- > 0;) {	/* the card's functions, removed last-first */
		dev = pci_get_slot(bus, PCI_DEVFN(0, fn));
		if (dev) {
			pci_stop_and_remove_bus_device_locked(dev);
			pci_dev_put(dev);
		}
	}

	pci_lock_rescan_remove();
	if (!list_empty(&bus->devices)) {
		ret = -EBUSY;
	} else {
		pci_scan_child_bus(bus);
		pci_assign_unassigned_bridge_resources(bridge);
		pci_bus_add_devices(bus);
	}
	pci_unlock_rescan_remove();
	pci_dev_put(bridge);
	return ret;
}

static void __exit pci_window_exit(void)
{
}

module_init(pci_window_init);
module_exit(pci_window_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Rescan a PCIe root port's bus with its windows re-sized");
