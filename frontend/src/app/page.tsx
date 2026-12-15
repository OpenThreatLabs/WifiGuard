const networks = [
  { ssid: "Campus_WiFi", bssid: "AA:BB:CC:11:22:33", security: "WPA2", signal: "85%", status: "Trusted", risk: 12 },
  { ssid: "Campus_WiFi", bssid: "DD:EE:FF:44:55:66", security: "Open", signal: "92%", status: "Suspicious", risk: 95 },
  { ssid: "Guest_Network", bssid: "11:22:33:44:55:66", security: "WPA3", signal: "67%", status: "Unknown", risk: 35 },
];

const stats = [
  { label: "Networks Detected", value: "12", icon: "⌁", color: "text-purple-400" },
  { label: "Trusted Networks", value: "08", icon: "◈", color: "text-green-400" },
  { label: "Suspicious Networks", value: "02", icon: "⚠", color: "text-red-400" },
  { label: "Threat Alerts", value: "05", icon: "◉", color: "text-pink-400" },
];

export default function Home() {
  return (
    <main className="min-h-screen bg-[#08070B] text-white flex">
      {/* Sidebar */}
      <aside className="hidden md:flex w-64 flex-col border-r border-white/10 bg-[#0D0B12] p-6">
        <h1 className="text-2xl font-bold tracking-wide">
          WiFi<span className="text-red-500">Guard</span>
        </h1>

        <p className="text-xs text-gray-500 mt-1">WIRELESS SECURITY PLATFORM</p>

        <nav className="mt-12 space-y-3">
          {["Dashboard", "Live Monitoring", "Trusted Networks", "Threat Alerts", "Settings"].map((item, i) => (
            <div
              key={item}
              className={`rounded-lg px-4 py-3 text-sm cursor-pointer ${i === 0
                  ? "bg-red-500/10 text-red-400 border border-red-500/20"
                  : "text-gray-400 hover:bg-white/5 hover:text-white"
                }`}
            >
              {["▦", "⌁", "◈", "⚠", "⚙"][i]} <span className="ml-3">{item}</span>
            </div>
          ))}
        </nav>

        <div className="mt-auto rounded-xl border border-purple-500/20 bg-purple-500/5 p-4">
          <p className="text-xs text-purple-400">SYSTEM STATUS</p>
          <p className="mt-2 text-sm text-green-400">● Operational</p>
          <p className="mt-1 text-xs text-gray-500">Monitoring interface ready</p>
        </div>
      </aside>

      {/* Main Content */}
      <section className="flex-1 min-w-0 p-5 md:p-9">
        {/* Header */}
        <header className="flex flex-wrap justify-between items-center gap-4 mb-10">
          <div>
            <p className="text-sm text-gray-500">OVERVIEW / DASHBOARD</p>
            <h2 className="text-3xl font-bold mt-2">Security Dashboard</h2>
            <p className="text-sm text-gray-500 mt-1">
              Monitor wireless networks and identify potential threats.
            </p>
          </div>

          <div className="flex items-center gap-3">
            <span className="text-xs text-green-400 border border-green-500/20 bg-green-500/5 px-3 py-2 rounded-lg">
              ● SYSTEM ONLINE
            </span>
            <button className="bg-red-500 hover:bg-red-600 px-4 py-2 rounded-lg text-sm font-medium transition">
              Scan Networks
            </button>
          </div>
        </header>

        {/* Statistics */}
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-5 mb-8">
          {stats.map((stat) => (
            <div key={stat.label} className="rounded-xl border border-white/10 bg-[#15121B] p-5 hover:border-purple-500/30 transition">
              <div className="flex justify-between items-center">
                <p className="text-sm text-gray-400">{stat.label}</p>
                <span className={`text-2xl ${stat.color}`}>{stat.icon}</span>
              </div>
              <h3 className="text-3xl font-bold mt-5">{stat.value}</h3>
              <p className="text-xs text-gray-600 mt-2">Sample dashboard data</p>
            </div>
          ))}
        </div>

        {/* Network Table */}
        <section className="rounded-xl border border-white/10 bg-[#15121B] p-5 mb-8">
          <div className="flex justify-between items-center mb-6">
            <div>
              <h3 className="text-lg font-semibold">Detected Networks</h3>
              <p className="text-xs text-gray-500 mt-1">Wireless access point overview</p>
            </div>
            <span className="text-xs text-purple-400">VIEW ALL →</span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="text-gray-500 border-b border-white/10">
                <tr>
                  <th className="pb-4">SSID</th>
                  <th className="pb-4">BSSID</th>
                  <th className="pb-4">Security</th>
                  <th className="pb-4">Signal</th>
                  <th className="pb-4">Risk Score</th>
                  <th className="pb-4">Status</th>
                </tr>
              </thead>
              <tbody>
                {networks.map((network) => (
                  <tr key={network.bssid} className="border-b border-white/5 hover:bg-white/[0.02]">
                    <td className="py-5 font-medium">{network.ssid}</td>
                    <td className="text-gray-500">{network.bssid}</td>
                    <td className="text-gray-300">{network.security}</td>
                    <td>{network.signal}</td>
                    <td>
                      <span className={network.risk > 65 ? "text-red-400" : "text-purple-400"}>
                        {network.risk}/100
                      </span>
                    </td>
                    <td>
                      <span className={`text-xs px-3 py-1 rounded-full ${network.status === "Trusted"
                          ? "bg-green-500/10 text-green-400"
                          : network.status === "Suspicious"
                            ? "bg-red-500/10 text-red-400"
                            : "bg-purple-500/10 text-purple-400"
                        }`}>
                        {network.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Alerts */}
        <section className="rounded-xl border border-red-500/20 bg-[#15121B] p-5">
          <h3 className="text-lg font-semibold mb-5">Recent Security Alerts</h3>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border border-red-500/10 bg-red-500/5 rounded-lg p-4">
            <div>
              <p className="text-sm font-medium text-red-400">⚠ Potential Evil Twin Detected</p>
              <p className="text-xs text-gray-500 mt-2">
                Campus_WiFi · DD:EE:FF:44:55:66
              </p>
            </div>
            <span className="text-xs text-red-400 border border-red-500/20 px-3 py-1 rounded-full">
              HIGH RISK
            </span>
          </div>
        </section>

        <footer className="text-center text-xs text-gray-600 mt-10">
          WiFiGuard · Wireless Threat Detection & Monitoring
        </footer>
      </section>
    </main>
  );
}