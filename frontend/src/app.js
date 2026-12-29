import {
    PieChart,
    Pie,
    Cell,
    BarChart,
    Bar,
    XAxis,
    YAxis,
    CartesianGrid,
    Tooltip,
    ResponsiveContainer
} from 'recharts';
import React, { useState, useEffect, useCallback, useMemo } from 'react';
import VideoBackground from './components/VideoBackground';
import Header from './components/Header';
import Chatbot from './components/Chatbot';

const API_BASE =
    process.env.REACT_APP_API_URL ||
    'https://unishield-backend.vercel.app';

const ADMIN_USERNAME = process.env.REACT_APP_ADMIN_USER || 'admin';
const ADMIN_PASSWORD = process.env.REACT_APP_ADMIN_PASS || 'UniShield@2026';
const LOG_LIMIT = 1000;

function App() {
    const [isAuthenticated, setIsAuthenticated] = useState(
        () => sessionStorage.getItem('unishield_admin_auth') === 'true'
    );

    const [loginUser, setLoginUser] = useState('');
    const [loginPass, setLoginPass] = useState('');
    const [loginError, setLoginError] = useState('');

    const [activeTab, setActiveTab] = useState('overview');
    const [theme, setTheme] = useState('light');

    const [vulnerabilities, setVulnerabilities] = useState([]);
    const [liveLogs, setLiveLogs] = useState([]);
    const [blockedIps, setBlockedIps] = useState([]);

    const [busyIp, setBusyIp] = useState('');
    const [manualIpInput, setManualIpInput] = useState('');
    const [autoBlockRepeaters, setAutoBlockRepeaters] = useState(false);
    const [autoSync, setAutoSync] = useState(true);
    const [inspectedLog, setInspectedLog] = useState(null);

    const [clearingLogs, setClearingLogs] = useState(false);
    const [clearPeriod, setClearPeriod] = useState('1');
    const [socNotice, setSocNotice] = useState('');

    const [logFilter, setLogFilter] = useState('ALL');
    const [attackTypeFilter, setAttackTypeFilter] = useState('ALL');
    const [logSearch, setLogSearch] = useState('');

    const [searchQuery, setSearchQuery] = useState('');
    const [severityFilter, setSeverityFilter] = useState('ALL');
    const [kevOnly, setKevOnly] = useState(false);
    const [selectedVuln, setSelectedVuln] = useState(null);

    // ADMIN LOGIN
    const handleAdminLogin = (e) => {
        e.preventDefault();

        if (
            loginUser.trim() === ADMIN_USERNAME &&
            loginPass === ADMIN_PASSWORD
        ) {
            sessionStorage.setItem('unishield_admin_auth', 'true');
            setIsAuthenticated(true);
            setLoginError('');
            setLoginPass('');
        } else {
            setLoginError('Invalid admin username or password.');
        }
    };

    // ADMIN LOGOUT
    const handleAdminLogout = () => {
        sessionStorage.removeItem('unishield_admin_auth');
        setIsAuthenticated(false);
        setLoginUser('');
        setLoginPass('');
        setVulnerabilities([]);
        setLiveLogs([]);
        setBlockedIps([]);
    };

    // FETCH VULNERABILITIES
    useEffect(() => {
        if (!isAuthenticated) return;

        let cancelled = false;

        const fetchVulnerabilities = async () => {
            try {
                const response = await fetch(
                    `${API_BASE}/?endpoint=vulnerabilities`
                );

                if (!response.ok) {
                    throw new Error(`HTTP ${response.status}`);
                }

                const data = await response.json();

                if (!cancelled && Array.isArray(data)) {
                    setVulnerabilities(data);
                    setSelectedVuln(data.length > 0 ? data[0] : null);
                }
            } catch (error) {
                console.error('Error fetching vulnerabilities:', error);
            }
        };

        fetchVulnerabilities();

        return () => {
            cancelled = true;
        };
    }, [isAuthenticated]);

    // FETCH LIVE LOGS AND BLOCKED IPS
    const fetchLogsAndBlocked = useCallback(async () => {
        try {
            const [logsRes, blockedRes] = await Promise.all([
                fetch(`${API_BASE}/?endpoint=logs&limit=${LOG_LIMIT}`),
                fetch(`${API_BASE}/?endpoint=blocked_ips`)
            ]);

            if (!logsRes.ok) {
                throw new Error(`Logs API error: ${logsRes.status}`);
            }

            const logsData = await logsRes.json();

            const parsedLogs = Array.isArray(logsData)
                ? logsData
                : [];

            setLiveLogs(parsedLogs);

            if (blockedRes.ok) {
                const blockedData = await blockedRes.json();

                if (Array.isArray(blockedData)) {
                    const serverIps = blockedData
                        .map(item =>
                            String(item.ip_address || '').trim()
                        )
                        .filter(Boolean);

                    // Server data is the source of truth.
                    setBlockedIps([...new Set(serverIps)]);
                }
            } else {
                console.error(
                    'Blocked IP API error:',
                    blockedRes.status
                );
            }
        } catch (error) {
            console.error('Error fetching live logs:', error);
        }
    }, []);

    // AUTOMATIC LIVE SYNCHRONIZATION
    useEffect(() => {
        if (!isAuthenticated) return;

        fetchLogsAndBlocked();

        if (!autoSync) return undefined;

        const interval = setInterval(() => {
            fetchLogsAndBlocked();
        }, 5000);

        return () => clearInterval(interval);
    }, [
        isAuthenticated,
        fetchLogsAndBlocked,
        autoSync
    ]);

    // BLOCKED IP SET
    const blockedSet = useMemo(
        () => new Set(blockedIps),
        [blockedIps]
    );

    // IP HIT COUNTS
    const ipHitCounts = useMemo(() => {
        const map = {};

        liveLogs.forEach(item => {
            const ip = (item.ip_address || 'Unknown').trim();
            map[ip] = (map[ip] || 0) + 1;
        });

        return map;
    }, [liveLogs]);

    // ATTACK BREAKDOWN
    const attackBreakdown = useMemo(() => {
        const counts = {};

        liveLogs.forEach(item => {
            const type = (
                item.attack_type ||
                item.type ||
                'NORMAL_TRAFFIC'
            ).toUpperCase();

            counts[type] = (counts[type] || 0) + 1;
        });

        return Object.entries(counts).sort(
            (a, b) => b[1] - a[1]
        );
    }, [liveLogs]);

    // BLOCK / UNBLOCK IP
    const handleToggleBlockIp = useCallback(
        async (ipAddress, forceMode = null) => {
            const cleanIp = String(ipAddress || '').trim();

            if (
                !cleanIp ||
                cleanIp === 'Unknown' ||
                busyIp
            ) {
                return;
            }

            const currentlyBlocked =
                forceMode === 'block'
                    ? false
                    : forceMode === 'unblock'
                        ? true
                        : blockedSet.has(cleanIp);

            const endpoint = currentlyBlocked
                ? 'unblock_ip'
                : 'block_ip';

            setBusyIp(cleanIp);
            setSocNotice('');

            try {
                const response = await fetch(
                    `${API_BASE}/?endpoint=${endpoint}`,
                    {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json'
                        },
                        body: JSON.stringify({
                            ip_address: cleanIp,
                            reason: 'Blocked via UniShield SOC Console'
                        })
                    }
                );

                const data = await response.json().catch(() => ({}));

                if (!response.ok) {
                    throw new Error(
                        data.error || `HTTP ${response.status}`
                    );
                }

                setSocNotice(
                    currentlyBlocked
                        ? `IP ${cleanIp} unblocked successfully.`
                        : `IP ${cleanIp} blocked successfully.`
                );

                await fetchLogsAndBlocked();

            } catch (error) {
                console.error('IP firewall error:', error);

                setSocNotice(
                    `Failed to update ${cleanIp}: ${error.message}`
                );
            } finally {
                setBusyIp('');
            }
        },
        [blockedSet, fetchLogsAndBlocked, busyIp]
    );

    // AUTO BLOCK REPEAT ATTACKERS
    useEffect(() => {
        if (
            !autoBlockRepeaters ||
            !isAuthenticated ||
            liveLogs.length === 0 ||
            busyIp
        ) {
            return;
        }

        const offenderCounts = {};

        liveLogs.forEach(item => {
            const type = (
                item.attack_type ||
                item.type ||
                'NORMAL_TRAFFIC'
            ).toUpperCase();

            const ip = (item.ip_address || '').trim();

            if (
                !type.includes('NORMAL') &&
                ip &&
                ip !== 'Unknown'
            ) {
                offenderCounts[ip] =
                    (offenderCounts[ip] || 0) + 1;
            }
        });

        const candidate = Object.entries(offenderCounts).find(
            ([ip, count]) =>
                count >= 5 && !blockedSet.has(ip)
        );

        if (candidate) {
            handleToggleBlockIp(candidate[0], 'block');
        }
    }, [
        autoBlockRepeaters,
        isAuthenticated,
        liveLogs,
        blockedSet,
        busyIp,
        handleToggleBlockIp
    ]);

    // MANUAL IP SUBMISSION
    const handleManualIpSubmit = async (e) => {
        e.preventDefault();

        const ip = manualIpInput.trim();

        if (!ip || busyIp) return;

        await handleToggleBlockIp(ip);

        setManualIpInput('');
    };

    // CLEAR OLD LOGS
    const handleClearOldLogs = async () => {
        const message =
            clearPeriod === 'ALL'
                ? 'Delete ALL stored logs?'
                : `Delete logs older than ${clearPeriod} day(s)?`;

        if (!window.confirm(message)) return;

        setClearingLogs(true);
        setSocNotice('');

        try {
            const payload =
                clearPeriod === 'ALL'
                    ? { all: true }
                    : {
                        all: false,
                        older_than_days: Number(clearPeriod)
                    };

            const response = await fetch(
                `${API_BASE}/?endpoint=clear_logs`,
                {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify(payload)
                }
            );

            const data = await response.json().catch(() => ({}));

            if (!response.ok) {
                throw new Error(
                    data.error || `HTTP ${response.status}`
                );
            }

            setSocNotice(
                `Purged ${data.deleted_count ?? 0} old log(s). ` +
                `Active records remaining: ${data.remaining_count ?? 0}.`
            );

            await fetchLogsAndBlocked();

        } catch (error) {
            console.error('Error clearing logs:', error);
            setSocNotice(`Failed to clear logs: ${error.message}`);
        } finally {
            setClearingLogs(false);
        }
    };

    // SOFTWARE NAME
    const getSoftwareName = (v) =>
        v.software_name ||
        v.software ||
        v.product ||
        'Web Stack';

    // CVE FILTERING
    const filteredVulns = vulnerabilities.filter(v => {
        const software = getSoftwareName(v).toLowerCase();
        const cveId = (v.cve_id || '').toLowerCase();
        const query = searchQuery.toLowerCase();

        const matchesSearch =
            cveId.includes(query) ||
            software.includes(query);

        const matchesSeverity =
            severityFilter === 'ALL' ||
            (v.severity || '').toUpperCase() === severityFilter;

        const matchesKev = !kevOnly || Boolean(v.is_kev);

        return matchesSearch && matchesSeverity && matchesKev;
    });

    // DETECT THREAT LOG
    const isThreatLog = (log) => {
        const type = (
            log.attack_type ||
            log.type ||
            'NORMAL_TRAFFIC'
        ).toUpperCase();

        return !type.includes('NORMAL');
    };

    // FILTER LOGS
    const filteredAttackLogs = useMemo(() => {
        return liveLogs.filter(log => {
            const type = (
                log.attack_type ||
                log.type ||
                'NORMAL_TRAFFIC'
            ).toUpperCase();

            const ip = (log.ip_address || '').toLowerCase();
            const endpoint = (
                log.endpoint ||
                log.log ||
                '/'
            ).toLowerCase();

            const query = logSearch.trim().toLowerCase();

            const isBlocked =
                Boolean(log.blocked) ||
                blockedSet.has(log.ip_address);

            if (
                logFilter === 'ATTACKS' &&
                !isThreatLog(log)
            ) return false;

            if (
                logFilter === 'NORMAL' &&
                isThreatLog(log)
            ) return false;

            if (
                logFilter === 'BLOCKED' &&
                !isBlocked
            ) return false;

            if (
                attackTypeFilter !== 'ALL' &&
                type !== attackTypeFilter
            ) return false;

            if (
                query &&
                !ip.includes(query) &&
                !endpoint.includes(query) &&
                !type.includes(query)
            ) return false;

            return true;
        });
    }, [
        liveLogs,
        logFilter,
        attackTypeFilter,
        logSearch,
        blockedSet
    ]);

    // EXPORT LOGS TO CSV
    const handleExportLogsCsv = () => {
        const headers = [
            'ID',
            'Type',
            'Endpoint',
            'IP Address',
            'Hits',
            'Blocked',
            'Timestamp'
        ];

        const rows = filteredAttackLogs.map(log => {
            const ip = log.ip_address || 'Unknown';

            const blocked =
                Boolean(log.blocked) ||
                blockedSet.has(ip);

            const timestamp =
                log.created_at ||
                log.timestamp ||
                '';

            return [
                log.id ?? '',
                log.attack_type || log.type || 'NORMAL_TRAFFIC',
                log.endpoint || '/',
                ip,
                ipHitCounts[ip] || 1,
                blocked ? 'BLOCKED' : 'ALLOWED',
                timestamp
            ]
                .map(value =>
                    `"${String(value).replace(/"/g, '""')}"`
                )
                .join(',');
        });

        const blob = new Blob(
            [[headers.join(','), ...rows].join('\n')],
            { type: 'text/csv;charset=utf-8;' }
        );

        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');

        link.href = url;
        link.download =
            `unishield-attack-map-${new Date()
                .toISOString()
                .slice(0, 10)}.csv`;

        document.body.appendChild(link);
        link.click();
        link.remove();

        URL.revokeObjectURL(url);
    };
    // VULNERABILITY SEVERITY GRAPH
    const severityLevels = [
        { name: 'Critical', color: '#ef4444' },
        { name: 'High', color: '#f97316' },
        { name: 'Medium', color: '#eab308' },
        { name: 'Low', color: '#22c55e' },
        { name: 'Unknown', color: '#94a3b8' }
    ];

    const severityChartData = severityLevels.map(item => ({
        ...item,
        value: vulnerabilities.filter(v => {
            const severity = String(v.severity || '')
                .trim()
                .toUpperCase();

            if (item.name === 'Unknown') {
                return ![
                    'CRITICAL',
                    'HIGH',
                    'MEDIUM',
                    'LOW'
                ].includes(severity);
            }

            return severity === item.name.toUpperCase();
        }).length
    }));

    const maxSeverity = Math.max(
        1,
        ...severityChartData.map(item => item.value)
    );
    // DASHBOARD COUNTS
    const criticalCount = vulnerabilities.filter(
        v => (v.severity || '').toUpperCase() === 'CRITICAL'
    ).length;

    const kevCount = vulnerabilities.filter(
        v => Boolean(v.is_kev)
    ).length;

    const attackCount = liveLogs.filter(
        log => isThreatLog(log)
    ).length;

    const uniqueIpCount = Object.keys(ipHitCounts).length;

    // THEME
    const getThemeTextClasses = () => {
        if (theme === 'neon') {
            return 'text-cyan-400 selection:bg-cyan-500 selection:text-black';
        }

        if (theme === 'night') {
            return 'text-gray-100 selection:bg-red-900 selection:text-white';
        }

        return 'text-gray-900 selection:bg-[#6b1d1d] selection:text-white';
    };

    // LOGIN SCREEN
    if (!isAuthenticated) {
        return (
            <div className="min-h-screen bg-[#0b0d12] text-white flex items-center justify-center p-6 font-sans">
                <div className="w-full max-w-md bg-black/70 border border-white/20 rounded-lg p-8 shadow-2xl">

                    <div className="mb-6 border-b border-white/10 pb-4">
                        <p className="text-xs font-mono uppercase tracking-widest text-red-400">
                            UNISHIELD SECURITY GATE
                        </p>

                        <h1 className="text-2xl font-black mt-1">
                            ADMIN LOGIN REQUIRED
                        </h1>

                        <p className="text-xs text-white/60 mt-1">
                            Authorized personnel only. Enter admin credentials to access monitoring and IP firewall controls.
                        </p>
                    </div>

                    <form
                        onSubmit={handleAdminLogin}
                        className="space-y-4"
                    >
                        <div>
                            <label className="block text-xs font-bold uppercase tracking-wider text-white/70 mb-1.5">
                                Admin Username
                            </label>

                            <input
                                type="text"
                                value={loginUser}
                                onChange={e => setLoginUser(e.target.value)}
                                placeholder="Enter admin username"
                                required
                                className="w-full bg-black/60 border border-white/25 rounded px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-red-500"
                            />
                        </div>

                        <div>
                            <label className="block text-xs font-bold uppercase tracking-wider text-white/70 mb-1.5">
                                Password
                            </label>

                            <input
                                type="password"
                                value={loginPass}
                                onChange={e => setLoginPass(e.target.value)}
                                placeholder="Enter admin password"
                                required
                                className="w-full bg-black/60 border border-white/25 rounded px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-red-500"
                            />
                        </div>

                        {loginError && (
                            <div className="text-xs font-mono text-red-400 bg-red-950/40 border border-red-500/40 rounded p-2.5">
                                {loginError}
                            </div>
                        )}

                        <button
                            type="submit"
                            className="w-full bg-[#6b1d1d] hover:bg-[#521616] text-white font-bold text-sm tracking-wider py-3 rounded transition-all"
                        >
                            UNLOCK UNISHIELD DASHBOARD
                        </button>
                    </form>
                </div>
            </div>
        );
    }

    // MAIN DASHBOARD
    return (
        <div className={`relative min-h-screen font-sans ${getThemeTextClasses()}`}>

            <VideoBackground
                activeTab={activeTab}
                theme={theme}
            />

            <div className="relative z-10">

                <Header
                    activeTab={activeTab}
                    setActiveTab={setActiveTab}
                    theme={theme}
                    setTheme={setTheme}
                />

                <div className="max-w-7xl mx-auto px-8 pt-4 flex justify-end">
                    <button
                        onClick={handleAdminLogout}
                        className="px-3.5 py-1.5 text-xs font-mono font-bold uppercase tracking-wider bg-black/60 hover:bg-red-700 text-white border border-white/25 rounded transition-all"
                    >
                        LOCK / LOGOUT
                    </button>
                </div>

                <main className="p-8 pt-4 max-w-7xl mx-auto">

                    {/* OVERVIEW TAB */}
                    {activeTab === 'overview' && (
                        <div className="space-y-12">

                            <div className="py-8 border-b border-white/10">
                                <h2 className="text-6xl font-black tracking-tight leading-tight">
                                    KNOW WHAT TO PATCH<br />
                                    BEFORE ATTACKERS DO.
                                </h2>

                                <p className="mt-4 text-xl opacity-80 max-w-3xl leading-relaxed">
                                    UniShield matches public vulnerability data with web server logs and ranks which university software IT should fix first.
                                </p>

                                <div className="mt-8 flex space-x-4">
                                    <button
                                        onClick={() => setActiveTab('fixFirst')}
                                        className="bg-[#6b1d1d] text-white px-8 py-3.5 font-bold text-sm tracking-wider rounded shadow hover:bg-[#521616] transition-all"
                                    >
                                        OPEN THE DASHBOARD
                                    </button>

                                    <button
                                        onClick={() => setActiveTab('attackMap')}
                                        className="bg-black/50 border border-white/30 text-white px-8 py-3.5 font-bold text-sm tracking-wider rounded shadow hover:bg-white/10 transition-all"
                                    >
                                        VIEW LIVE ATTACKS ({liveLogs.length})
                                    </button>
                                </div>
                            </div>

                            <div className="border border-white/20 bg-black/40 backdrop-blur-md p-8 rounded shadow-sm relative">

                                <div className="flex justify-between items-center border-b border-white/10 pb-4 mb-6">
                                    <span className="text-xs font-mono font-bold uppercase tracking-wider opacity-70">
                                        LIVE TOPOLOGY MAP
                                    </span>

                                    <span className="text-xs font-mono bg-red-600/30 text-red-400 border border-red-500/30 px-2 py-1 rounded font-bold">
                                        {attackCount > 0
                                            ? `${attackCount} LIVE THREATS DETECTED`
                                            : 'CISA KEV ACTIVE MONITOR'}
                                    </span>
                                </div>

                                <div className="h-64 flex items-center justify-center relative bg-black/30 rounded border border-dashed border-white/20">

                                    <div className="grid grid-cols-4 gap-12 text-center w-full px-12">

                                        {[
                                            ['APACHE', '7.5'],
                                            ['WORDPRESS', '8.4'],
                                            ['PHP', '9.9'],
                                            ['MYSQL', '9.8']
                                        ].map(([name, score]) => (
                                            <div
                                                key={name}
                                                className="p-4 bg-black/50 border border-white/20 shadow-sm rounded font-mono font-bold text-sm"
                                            >
                                                {name}
                                                <div className="text-xs font-normal opacity-60 mt-1">
                                                    CVSS {score}
                                                </div>
                                            </div>
                                        ))}

                                    </div>

                                    <div className="absolute bg-[#6b1d1d] text-white px-4 py-2 rounded-full font-mono text-xs font-bold shadow-lg animate-pulse">
                                        KEV: ACTIVELY EXPLOITED ({kevCount})
                                    </div>
                                </div>
                            </div>

                            <div>
                                <h3 className="text-xs font-bold uppercase tracking-widest opacity-60 mb-6">
                                    HOW IT WORKS
                                </h3>

                                <div className="grid grid-cols-4 gap-6">

                                    {[
                                        ['01', 'EXTRACT', 'Pull CVE records from NVD and the CISA KEV list, and read live web server logs.'],
                                        ['02', 'TRANSFORM', 'Validate every record, remove duplicates and merge the sources.'],
                                        ['03', 'LOAD', 'Store clean tables in Neon PostgreSQL database.'],
                                        ['04', 'EXPLORE', 'See what to fix first, search any CVE and watch live attack patterns.']
                                    ].map(([number, title, description]) => (
                                        <div
                                            key={number}
                                            className="border border-white/20 p-6 bg-black/40 backdrop-blur-md shadow-sm rounded"
                                        >
                                            <span className="text-xs font-mono font-bold opacity-50">
                                                {number}
                                            </span>

                                            <h4 className="text-lg font-bold mt-2">
                                                {title}
                                            </h4>

                                            <p className="text-sm opacity-70 mt-2">
                                                {description}
                                            </p>
                                        </div>
                                    ))}

                                </div>
                            </div>
                        </div>
                    )}

                    {/* FIX FIRST TAB */}
                    {activeTab === 'fixFirst' && (
                        <div className="space-y-8">

                            <div>
                                <h2 className="text-4xl font-black">
                                    WHAT TO PATCH FIRST
                                </h2>

                                <p className="opacity-70 mt-1">
                                    Software ranked by severity, active exploitation and number of vulnerabilities.
                                </p>
                            </div>
                            {/* VULNERABILITY EDA DASHBOARD */}
                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">

                                {/* DONUT CHART */}
                                <div className="bg-black/70 border border-white/20 rounded-xl p-6 shadow-xl text-white">

                                    <h3 className="text-xl font-bold">
                                        Vulnerability Distribution
                                    </h3>

                                    <p className="text-sm text-gray-400 mb-4">
                                        Severity percentage breakdown
                                    </p>

                                    {vulnerabilities.length > 0 ? (

                                        <>
                                            <div className="relative w-full h-[300px]">

                                                <ResponsiveContainer width="100%" height="100%">

                                                    <PieChart>

                                                        <Pie
                                                            data={severityChartData.filter(
                                                                item => item.value > 0
                                                            )}
                                                            dataKey="value"
                                                            nameKey="name"
                                                            cx="50%"
                                                            cy="50%"
                                                            innerRadius={75}
                                                            outerRadius={110}
                                                            paddingAngle={4}
                                                            stroke="none"
                                                        >

                                                            {severityChartData
                                                                .filter(item => item.value > 0)
                                                                .map(item => (

                                                                    <Cell
                                                                        key={item.name}
                                                                        fill={item.color}
                                                                    />

                                                                ))}

                                                        </Pie>

                                                        <Tooltip
                                                            contentStyle={{
                                                                backgroundColor: '#111827',
                                                                border: '1px solid #374151',
                                                                borderRadius: '10px',
                                                                color: '#ffffff'
                                                            }}
                                                            itemStyle={{ color: '#ffffff' }}
                                                        />

                                                    </PieChart>

                                                </ResponsiveContainer>

                                                <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">

                                                    <span className="text-4xl font-black">
                                                        {vulnerabilities.length}
                                                    </span>

                                                    <span className="text-xs text-gray-400 uppercase">
                                                        Total CVEs
                                                    </span>

                                                </div>

                                            </div>

                                            <div className="space-y-3">

                                                {severityChartData.map(item => (

                                                    <div
                                                        key={item.name}
                                                        className="flex justify-between items-center text-sm"
                                                    >

                                                        <div className="flex items-center gap-2">

                                                            <span
                                                                className="w-3 h-3 rounded-full"
                                                                style={{
                                                                    backgroundColor: item.color
                                                                }}
                                                            />

                                                            <span>{item.name}</span>

                                                        </div>

                                                        <span className="font-bold">

                                                            {item.value}

                                                            <span className="text-gray-400 ml-2">

                                                                (
                                                                {(
                                                                    item.value /
                                                                    vulnerabilities.length *
                                                                    100
                                                                ).toFixed(1)}
                                                                %)

                                                            </span>

                                                        </span>

                                                    </div>

                                                ))}

                                            </div>

                                        </>

                                    ) : (

                                        <div className="h-[300px] flex items-center justify-center text-gray-400">
                                            No vulnerability data available.
                                        </div>

                                    )}

                                </div>

                                {/* BAR CHART */}
                                <div className="bg-black/70 border border-white/20 rounded-xl p-6 shadow-xl text-white">

                                    <h3 className="text-xl font-bold">
                                        Vulnerability Severity Analysis
                                    </h3>

                                    <p className="text-sm text-gray-400 mb-6">
                                        Number of CVEs in each severity category
                                    </p>

                                    <div className="w-full h-[350px]">

                                        <ResponsiveContainer width="100%" height="100%">

                                            <BarChart
                                                data={severityChartData}
                                                margin={{
                                                    top: 20,
                                                    right: 15,
                                                    left: 0,
                                                    bottom: 10
                                                }}
                                            >

                                                <CartesianGrid
                                                    strokeDasharray="3 3"
                                                    stroke="#374151"
                                                    vertical={false}
                                                />

                                                <XAxis
                                                    dataKey="name"
                                                    stroke="#9ca3af"
                                                    tick={{ fontSize: 12 }}
                                                />

                                                <YAxis
                                                    allowDecimals={false}
                                                    stroke="#9ca3af"
                                                />

                                                <Tooltip
                                                    cursor={{
                                                        fill: '#ffffff10'
                                                    }}
                                                    contentStyle={{
                                                        backgroundColor: '#111827',
                                                        border: '1px solid #374151',
                                                        borderRadius: '10px',
                                                        color: '#ffffff'
                                                    }}
                                                    itemStyle={{ color: '#ffffff' }}
                                                />

                                                <Bar
                                                    dataKey="value"
                                                    name="Vulnerabilities"
                                                    radius={[8, 8, 0, 0]}
                                                    maxBarSize={65}
                                                >

                                                    {severityChartData.map(item => (

                                                        <Cell
                                                            key={item.name}
                                                            fill={item.color}
                                                        />

                                                    ))}

                                                </Bar>

                                            </BarChart>

                                        </ResponsiveContainer>

                                    </div>

                                    <div className="mt-4 border-t border-white/20 pt-4 flex justify-between text-sm">

                                        <span className="text-gray-400">
                                            Total Vulnerabilities
                                        </span>

                                        <span className="font-bold text-cyan-400">
                                            {vulnerabilities.length}
                                        </span>

                                    </div>

                                </div>

                            </div>
                            <div className="grid grid-cols-4 gap-6 bg-black/40 backdrop-blur-md p-6 border border-white/25 shadow-sm rounded">

                                <div className="border-r border-white/10 pr-4">
                                    <p className="text-xs font-bold uppercase opacity-60 tracking-wider">
                                        Software Tracked
                                    </p>
                                    <p className="text-4xl font-black mt-2">5</p>
                                </div>

                                <div className="border-r border-white/10 pr-4">
                                    <p className="text-xs font-bold uppercase opacity-60 tracking-wider">
                                        CVEs Loaded
                                    </p>
                                    <p className="text-4xl font-black mt-2">
                                        {vulnerabilities.length}
                                    </p>
                                </div>

                                <div className="border-r border-white/10 pr-4">
                                    <p className="text-xs font-bold uppercase opacity-60 tracking-wider">
                                        Actively Exploited (KEV)
                                    </p>
                                    <p className="text-4xl font-black text-red-500 mt-2">
                                        {kevCount}
                                    </p>
                                </div>

                                <div>
                                    <p className="text-xs font-bold uppercase opacity-60 tracking-wider">
                                        Critical Severity
                                    </p>
                                    <p className="text-4xl font-black text-red-500 mt-2">
                                        {criticalCount}
                                    </p>
                                </div>
                            </div>

                            <div className="grid grid-cols-2 gap-8">

                                <div className="bg-black/40 backdrop-blur-md p-6 border border-white/25 shadow-sm rounded">
                                    <h3 className="font-bold text-sm tracking-wider uppercase opacity-80 mb-4 border-b border-white/10 pb-3">
                                        PRIORITY RANKING
                                    </h3>

                                    <table className="w-full text-left text-sm">
                                        <thead>
                                            <tr className="border-b border-white/10 opacity-60 text-xs font-bold">
                                                <th className="pb-3"># SOFTWARE</th>
                                                <th className="pb-3">CVSS</th>
                                                <th className="pb-3">KEV</th>
                                                <th className="pb-3">SCORE</th>
                                            </tr>
                                        </thead>

                                        <tbody className="divide-y divide-white/10">
                                            <tr>
                                                <td className="py-3.5 font-bold">WordPress</td>
                                                <td className="opacity-70">8.4</td>
                                                <td className="opacity-70">2</td>
                                                <td className="font-mono font-bold text-red-400">98</td>
                                            </tr>
                                            <tr>
                                                <td className="py-3.5 font-bold">PHP</td>
                                                <td className="opacity-70">9.9</td>
                                                <td className="opacity-70">4</td>
                                                <td className="font-mono font-bold text-red-400">92</td>
                                            </tr>
                                            <tr>
                                                <td className="py-3.5 font-bold">Apache</td>
                                                <td className="opacity-70">7.5</td>
                                                <td className="opacity-70">1</td>
                                                <td className="font-mono font-bold text-red-400">85</td>
                                            </tr>
                                            <tr>
                                                <td className="py-3.5 font-bold">MySQL</td>
                                                <td className="opacity-70">9.8</td>
                                                <td className="opacity-70">3</td>
                                                <td className="font-mono font-bold text-red-400">78</td>
                                            </tr>
                                        </tbody>
                                    </table>
                                </div>

                                <div className="bg-black/40 backdrop-blur-md p-6 border border-white/25 shadow-sm rounded">
                                    <h3 className="font-bold text-sm tracking-wider uppercase opacity-80 mb-4 border-b border-white/10 pb-3">
                                        SEVERITY MIX
                                    </h3>

                                    <div className="space-y-5">
                                        <div>
                                            <div className="flex justify-between text-xs font-bold mb-1">
                                                <span>WordPress</span>
                                                <span className="text-red-400">Critical</span>
                                            </div>
                                            <div className="w-full bg-white/10 h-3 rounded-full overflow-hidden">
                                                <div className="bg-red-600 h-3 w-4/5"></div>
                                            </div>
                                        </div>

                                        <div>
                                            <div className="flex justify-between text-xs font-bold mb-1">
                                                <span>PHP</span>
                                                <span className="text-red-400">Critical</span>
                                            </div>
                                            <div className="w-full bg-white/10 h-3 rounded-full overflow-hidden">
                                                <div className="bg-red-600 h-3 w-full"></div>
                                            </div>
                                        </div>

                                        <div>
                                            <div className="flex justify-between text-xs font-bold mb-1">
                                                <span>Apache</span>
                                                <span className="text-amber-400">High</span>
                                            </div>
                                            <div className="w-full bg-white/10 h-3 rounded-full overflow-hidden">
                                                <div className="bg-amber-500 h-3 w-3/5"></div>
                                            </div>
                                        </div>
                                    </div>
                                </div>

                            </div>
                        </div>
                    )}

                    {/* CVE EXPLORER TAB */}
                    {activeTab === 'explorer' && (
                        <div className="space-y-6">

                            <div>
                                <h2 className="text-4xl font-black">
                                    LOOK UP ANY VULNERABILITY
                                </h2>
                                <p className="opacity-70 mt-1">
                                    Search by CVE ID or software, then select an ID to read the details.
                                </p>
                            </div>

                            <div className="grid grid-cols-3 gap-6 bg-black/40 backdrop-blur-md p-5 border border-white/25 shadow-sm rounded">

                                <div>
                                    <label className="text-xs font-bold opacity-60 uppercase tracking-wider block mb-2">
                                        SEARCH
                                    </label>

                                    <input
                                        type="text"
                                        placeholder="CVE ID or software..."
                                        value={searchQuery}
                                        onChange={e => setSearchQuery(e.target.value)}
                                        className="w-full bg-black/50 border border-white/30 text-white placeholder-white/40 p-2.5 text-sm rounded focus:outline-none focus:border-red-500"
                                    />
                                </div>

                                <div>
                                    <label className="text-xs font-bold opacity-60 uppercase tracking-wider block mb-2">
                                        SEVERITY
                                    </label>

                                    <select
                                        value={severityFilter}
                                        onChange={e => setSeverityFilter(e.target.value)}
                                        className="w-full bg-black/60 border border-white/30 text-white p-2.5 text-sm rounded focus:outline-none focus:border-red-500"
                                    >
                                        <option value="ALL">ALL</option>
                                        <option value="CRITICAL">CRITICAL</option>
                                        <option value="HIGH">HIGH</option>
                                        <option value="MEDIUM">MEDIUM</option>
                                        <option value="LOW">LOW</option>
                                    </select>
                                </div>

                                <div className="flex items-end">
                                    <label className="flex items-center space-x-3 cursor-pointer pb-2.5">
                                        <input
                                            type="checkbox"
                                            checked={kevOnly}
                                            onChange={e => setKevOnly(e.target.checked)}
                                            className="w-4 h-4 accent-red-600"
                                        />
                                        <span className="text-sm font-bold opacity-90">
                                            ACTIVELY EXPLOITED ONLY
                                        </span>
                                    </label>
                                </div>
                            </div>

                            <div className="grid grid-cols-3 gap-6">

                                <div className="col-span-2 bg-black/40 backdrop-blur-md border border-white/25 shadow-sm rounded max-h-[500px] overflow-y-auto">
                                    <table className="w-full text-left text-sm">
                                        <thead className="bg-black/80 sticky top-0 border-b border-white/10 opacity-70 text-xs font-bold">
                                            <tr>
                                                <th className="p-3.5">CVE ID</th>
                                                <th className="p-3.5">SOFTWARE</th>
                                                <th className="p-3.5">CVSS</th>
                                                <th className="p-3.5">SEVERITY</th>
                                                <th className="p-3.5">KEV</th>
                                            </tr>
                                        </thead>

                                        <tbody className="divide-y divide-white/10">
                                            {filteredVulns.length > 0 ? (
                                                filteredVulns.map((v, idx) => (
                                                    <tr
                                                        key={v.cve_id || idx}
                                                        onClick={() => setSelectedVuln(v)}
                                                        className={`hover:bg-white/10 cursor-pointer transition-colors ${selectedVuln?.cve_id === v.cve_id
                                                            ? 'bg-white/15'
                                                            : ''
                                                            }`}
                                                    >
                                                        <td className="p-3.5 font-mono font-bold text-red-400">
                                                            {v.cve_id || 'N/A'}
                                                        </td>

                                                        <td className="p-3.5 font-medium">
                                                            {getSoftwareName(v)}
                                                        </td>

                                                        <td className="p-3.5 font-mono">
                                                            {v.cvss_score ?? 'N/A'}
                                                        </td>

                                                        <td className="p-3.5 font-bold text-red-400">
                                                            {v.severity || 'N/A'}
                                                        </td>

                                                        <td className="p-3.5 opacity-70">
                                                            {v.is_kev ? 'Yes' : 'No'}
                                                        </td>
                                                    </tr>
                                                ))
                                            ) : (
                                                <tr>
                                                    <td colSpan="5" className="p-6 text-center opacity-60">
                                                        No matching vulnerabilities found.
                                                    </td>
                                                </tr>
                                            )}
                                        </tbody>
                                    </table>
                                </div>

                                <div className="bg-black/40 backdrop-blur-md p-6 border border-white/25 shadow-sm rounded">

                                    <h3 className="text-xs uppercase font-bold opacity-60 tracking-wider mb-4 border-b border-white/10 pb-2">
                                        SELECTED VULNERABILITY
                                    </h3>

                                    {selectedVuln ? (
                                        <div className="space-y-4">

                                            <div>
                                                <h4 className="text-2xl font-black font-mono">
                                                    {selectedVuln.cve_id}
                                                </h4>

                                                <p className="text-xs font-bold opacity-60 uppercase mt-1">
                                                    Software: {getSoftwareName(selectedVuln)}
                                                </p>

                                                <p className="text-xs font-bold opacity-60 uppercase">
                                                    CVSS Score: {selectedVuln.cvss_score ?? 'N/A'}
                                                </p>
                                            </div>

                                            <div className="pt-3 border-t border-white/10 text-sm opacity-80 leading-relaxed space-y-3">
                                                <p>
                                                    <strong>Description:</strong>{' '}
                                                    {selectedVuln.description || 'Description not available from the data source.'}
                                                </p>

                                                <p>
                                                    <strong>Remediation:</strong>{' '}
                                                    Apply security updates in accordance with vendor guidance and CISA KEV directives.
                                                </p>
                                            </div>
                                        </div>
                                    ) : (
                                        <p className="text-sm opacity-60">
                                            Select a vulnerability row from the table to view details.
                                        </p>
                                    )}
                                </div>

                            </div>
                        </div>
                    )}

                    {/* ATTACK MAP TAB */}
                    {activeTab === 'attackMap' && (
                        <div className="space-y-6">

                            <div className="flex flex-wrap justify-between items-end gap-4">

                                <div>
                                    <h2 className="text-4xl font-black">
                                        LIVE WEBSITE ATTACK & TRAFFIC MONITORING
                                    </h2>

                                    <p className="opacity-70 mt-1">
                                        Up to {LOG_LIMIT} records from nexustechautomation.me with persistent IP firewall and retention controls.
                                    </p>
                                </div>

                                <div className="flex flex-wrap gap-2">

                                    <button
                                        onClick={() => setLogFilter('ALL')}
                                        className={`px-3.5 py-2 text-xs font-bold rounded border transition-all ${logFilter === 'ALL'
                                            ? 'bg-[#6b1d1d] text-white border-red-500'
                                            : 'bg-black/40 border-white/20 text-white hover:bg-white/10'
                                            }`}
                                    >
                                        ALL ({liveLogs.length})
                                    </button>

                                    <button
                                        onClick={() => setLogFilter('ATTACKS')}
                                        className={`px-3.5 py-2 text-xs font-bold rounded border transition-all ${logFilter === 'ATTACKS'
                                            ? 'bg-red-600 text-white border-red-400'
                                            : 'bg-black/40 border-white/20 text-red-400 hover:bg-white/10'
                                            }`}
                                    >
                                        THREATS ({attackCount})
                                    </button>

                                    <button
                                        onClick={() => setLogFilter('NORMAL')}
                                        className={`px-3.5 py-2 text-xs font-bold rounded border transition-all ${logFilter === 'NORMAL'
                                            ? 'bg-emerald-600 text-white border-emerald-400'
                                            : 'bg-black/40 border-white/20 text-emerald-400 hover:bg-white/10'
                                            }`}
                                    >
                                        NORMAL ({liveLogs.length - attackCount})
                                    </button>

                                    <button
                                        onClick={() => setLogFilter('BLOCKED')}
                                        className={`px-3.5 py-2 text-xs font-bold rounded border transition-all ${logFilter === 'BLOCKED'
                                            ? 'bg-amber-600 text-white border-amber-400'
                                            : 'bg-black/40 border-white/20 text-amber-300 hover:bg-white/10'
                                            }`}
                                    >
                                        BLOCKED ({blockedIps.length})
                                    </button>

                                </div>
                            </div>

                            {/* SOC SUMMARY */}
                            <div className="grid grid-cols-4 gap-4 bg-black/45 backdrop-blur-md p-4 border border-white/20 rounded">

                                <div>
                                    <div className="text-[11px] font-mono uppercase opacity-60">
                                        Loaded Logs (Max {LOG_LIMIT})
                                    </div>
                                    <div className="text-2xl font-black mt-0.5">
                                        {liveLogs.length}
                                    </div>
                                </div>

                                <div>
                                    <div className="text-[11px] font-mono uppercase text-red-400">
                                        Active Threats
                                    </div>
                                    <div className="text-2xl font-black text-red-400 mt-0.5">
                                        {attackCount}
                                    </div>
                                </div>

                                <div>
                                    <div className="text-[11px] font-mono uppercase text-yellow-300">
                                        Unique IPs
                                    </div>
                                    <div className="text-2xl font-black text-yellow-300 mt-0.5">
                                        {uniqueIpCount}
                                    </div>
                                </div>

                                <div>
                                    <div className="text-[11px] font-mono uppercase text-emerald-400">
                                        Blocked IPs
                                    </div>
                                    <div className="text-2xl font-black text-emerald-400 mt-0.5">
                                        {blockedIps.length}
                                    </div>
                                </div>

                            </div>

                            {/* IP FIREWALL CONTROLS */}
                            <div className="bg-black/45 backdrop-blur-md p-4 border border-white/25 rounded flex flex-wrap items-center justify-between gap-3">

                                <form
                                    onSubmit={handleManualIpSubmit}
                                    className="flex flex-wrap items-center gap-2"
                                >
                                    <input
                                        type="text"
                                        placeholder="Enter IP to block/unblock"
                                        value={manualIpInput}
                                        onChange={e => setManualIpInput(e.target.value)}
                                        className="bg-black/60 border border-white/25 text-white placeholder-white/40 px-3 py-2 text-xs font-mono rounded focus:outline-none focus:border-red-500 min-w-[240px]"
                                    />

                                    <button
                                        type="submit"
                                        disabled={
                                            !manualIpInput.trim() ||
                                            Boolean(busyIp)
                                        }
                                        className="px-3.5 py-2 text-xs font-bold bg-[#6b1d1d] hover:bg-[#521616] text-white rounded transition-all disabled:opacity-50"
                                    >
                                        {blockedSet.has(manualIpInput.trim())
                                            ? 'UNBLOCK IP'
                                            : 'APPLY IP RULE'}
                                    </button>
                                </form>

                                <div className="flex flex-wrap items-center gap-2">

                                    <button
                                        type="button"
                                        onClick={() => setAutoBlockRepeaters(prev => !prev)}
                                        className={`px-3 py-2 text-xs font-bold rounded border transition-all ${autoBlockRepeaters
                                            ? 'bg-red-700 text-white border-red-400'
                                            : 'bg-black/60 text-white/80 border-white/20 hover:bg-white/10'
                                            }`}
                                    >
                                        {autoBlockRepeaters
                                            ? 'AUTO-BLOCK >=5 HITS: ON'
                                            : 'AUTO-BLOCK >=5 HITS: OFF'}
                                    </button>

                                    <button
                                        type="button"
                                        onClick={() => setAutoSync(prev => !prev)}
                                        className={`px-3 py-2 text-xs font-bold rounded border transition-all ${autoSync
                                            ? 'bg-emerald-700 text-white border-emerald-400'
                                            : 'bg-black/60 text-white/80 border-white/20 hover:bg-white/10'
                                            }`}
                                    >
                                        {autoSync
                                            ? 'LIVE SYNC: ON (5s)'
                                            : 'LIVE SYNC: PAUSED'}
                                    </button>

                                    <button
                                        type="button"
                                        onClick={fetchLogsAndBlocked}
                                        className="px-3 py-2 text-xs font-bold bg-black/60 hover:bg-white/10 text-white border border-white/20 rounded transition-all"
                                    >
                                        REFRESH
                                    </button>

                                </div>
                            </div>

                            {/* SEARCH AND EXPORT */}
                            <div className="bg-black/45 backdrop-blur-md p-4 border border-white/25 rounded flex flex-wrap items-center justify-between gap-3">

                                <div className="flex flex-wrap items-center gap-3">

                                    <input
                                        type="text"
                                        placeholder="Search IP or endpoint..."
                                        value={logSearch}
                                        onChange={e => setLogSearch(e.target.value)}
                                        className="bg-black/60 border border-white/25 text-white placeholder-white/40 px-3 py-2 text-xs rounded focus:outline-none focus:border-red-500 min-w-[200px]"
                                    />

                                    <select
                                        value={attackTypeFilter}
                                        onChange={e => setAttackTypeFilter(e.target.value)}
                                        className="bg-black/70 border border-white/25 text-white px-3 py-2 text-xs rounded focus:outline-none focus:border-red-500"
                                    >
                                        <option value="ALL">All Attack Types</option>
                                        <option value="SQL_INJECTION">SQL_INJECTION</option>
                                        <option value="XSS_ATTACK">XSS_ATTACK</option>
                                        <option value="PATH_TRAVERSAL">PATH_TRAVERSAL</option>
                                        <option value="BRUTE_FORCE_PROBE">BRUTE_FORCE_PROBE</option>
                                        <option value="NORMAL_TRAFFIC">NORMAL_TRAFFIC</option>
                                    </select>

                                    <button
                                        type="button"
                                        onClick={handleExportLogsCsv}
                                        className="px-3 py-2 text-xs font-bold bg-blue-700 hover:bg-blue-600 text-white rounded transition-all"
                                    >
                                        EXPORT CSV
                                    </button>

                                </div>

                                <div className="flex flex-wrap items-center gap-2">

                                    <select
                                        value={clearPeriod}
                                        onChange={e => setClearPeriod(e.target.value)}
                                        className="bg-black/70 border border-white/25 text-amber-300 px-2.5 py-2 text-xs rounded focus:outline-none"
                                    >
                                        <option value="1">Older than 1 Day</option>
                                        <option value="7">Older than 7 Days</option>
                                        <option value="ALL">All Logs (Fresh Start)</option>
                                    </select>

                                    <button
                                        type="button"
                                        disabled={clearingLogs}
                                        onClick={handleClearOldLogs}
                                        className="px-3.5 py-2 text-xs font-bold bg-red-800 hover:bg-red-700 text-white border border-red-500/50 rounded transition-all disabled:opacity-50"
                                    >
                                        {clearingLogs
                                            ? 'CLEARING...'
                                            : 'CLEAR OLD DATA'}
                                    </button>

                                </div>
                            </div>

                            {/* ATTACK BREAKDOWN */}
                            {attackBreakdown.length > 0 && (
                                <div className="flex flex-wrap gap-2 text-xs font-mono">

                                    {attackBreakdown.map(([name, count]) => (
                                        <button
                                            key={name}
                                            type="button"
                                            onClick={() =>
                                                setAttackTypeFilter(prev =>
                                                    prev === name ? 'ALL' : name
                                                )
                                            }
                                            className={`px-3 py-1 rounded border transition-all ${attackTypeFilter === name
                                                ? 'bg-red-600 text-white border-red-400'
                                                : 'bg-black/50 text-white/80 border-white/15 hover:bg-white/10'
                                                }`}
                                        >
                                            {name}: <strong>{count}</strong>
                                        </button>
                                    ))}

                                </div>
                            )}

                            {/* STATUS MESSAGE */}
                            {socNotice && (
                                <div className="bg-black/65 border border-cyan-500/40 text-cyan-200 text-xs font-mono px-4 py-2.5 rounded">
                                    {socNotice}
                                </div>
                            )}

                            {/* BLOCKED IPS */}
                            {blockedIps.length > 0 && (
                                <div className="bg-red-950/35 border border-red-500/40 px-4 py-3 rounded flex flex-wrap items-center gap-2 text-xs">

                                    <span className="font-mono font-bold text-red-300 uppercase mr-1">
                                        Blocked IPs:
                                    </span>

                                    {blockedIps.map(ip => (
                                        <span
                                            key={ip}
                                            className="inline-flex items-center gap-2 bg-black/60 border border-white/15 px-2.5 py-1 rounded font-mono"
                                        >
                                            <span className="text-yellow-300">
                                                {ip}
                                            </span>

                                            <button
                                                type="button"
                                                disabled={Boolean(busyIp)}
                                                onClick={() =>
                                                    handleToggleBlockIp(ip, 'unblock')
                                                }
                                                className="px-2 py-0.5 bg-emerald-600 hover:bg-emerald-500 text-white font-bold rounded text-[11px] disabled:opacity-50"
                                            >
                                                {busyIp === ip ? '...' : 'UNBLOCK'}
                                            </button>
                                        </span>
                                    ))}

                                </div>
                            )}

                            {/* LIVE LOG TABLE */}
                            <div className="bg-black/40 backdrop-blur-md p-6 border border-white/25 shadow-sm rounded">

                                <h3 className="font-bold text-sm tracking-wider uppercase opacity-80 mb-4 border-b border-white/10 pb-3">
                                    LIVE TRAFFIC LOGS & IP FIREWALL ({filteredAttackLogs.length} SHOWN • CLICK ROW TO INSPECT)
                                </h3>

                                {filteredAttackLogs.length === 0 ? (
                                    <p className="text-sm opacity-60 py-6 text-center">
                                        No matching traffic logs found.
                                    </p>
                                ) : (

                                    <div className="overflow-x-auto">

                                        <table className="w-full text-left text-sm">

                                            <thead>
                                                <tr className="border-b border-white/10 opacity-60 text-xs font-bold">
                                                    <th className="pb-3">STATUS / TYPE</th>
                                                    <th className="pb-3">PAYLOAD / ENDPOINT</th>
                                                    <th className="pb-3">ATTACKER REAL IP</th>
                                                    <th className="pb-3">HITS</th>
                                                    <th className="pb-3">TIME</th>
                                                    <th className="pb-3">FIREWALL ACTION</th>
                                                </tr>
                                            </thead>

                                            <tbody className="divide-y divide-white/10">

                                                {filteredAttackLogs.map((log, idx) => {
                                                    const isAttack = isThreatLog(log);
                                                    const ip = log.ip_address || 'Unknown';

                                                    const isBlocked =
                                                        Boolean(log.blocked) ||
                                                        blockedSet.has(ip);

                                                    const hits = ipHitCounts[ip] || 1;

                                                    const timestamp =
                                                        log.created_at ||
                                                        log.timestamp;

                                                    const parsedTime = timestamp
                                                        ? new Date(timestamp)
                                                        : null;

                                                    return (
                                                        <tr
                                                            key={log.id || idx}
                                                            onClick={() => setInspectedLog(log)}
                                                            className={`cursor-pointer transition-colors ${isBlocked
                                                                ? 'bg-amber-950/30 hover:bg-amber-900/35'
                                                                : isAttack
                                                                    ? 'bg-red-950/30 hover:bg-red-900/40'
                                                                    : 'hover:bg-white/5'
                                                                }`}
                                                        >

                                                            <td className={`py-3 font-mono font-bold ${isAttack
                                                                ? 'text-red-400'
                                                                : 'text-emerald-400'
                                                                }`}>
                                                                {isAttack
                                                                    ? `🚨 ${log.attack_type || log.type}`
                                                                    : '✅ NORMAL_VISIT'}

                                                                {isBlocked && (
                                                                    <span className="ml-2 text-[10px] px-1.5 py-0.5 bg-red-600/40 border border-red-400/50 text-red-200 rounded">
                                                                        BLOCKED
                                                                    </span>
                                                                )}
                                                            </td>

                                                            <td className="py-3 font-mono text-cyan-300 max-w-xs truncate">
                                                                {log.endpoint || '/'}
                                                            </td>

                                                            <td className="py-3 font-mono font-bold text-yellow-300">
                                                                {ip}
                                                            </td>

                                                            <td className={`py-3 font-mono text-xs ${hits >= 5
                                                                ? 'text-red-400 font-bold'
                                                                : 'opacity-75'
                                                                }`}>
                                                                {hits}x
                                                            </td>

                                                            <td className="py-3 opacity-70 text-xs">
                                                                {parsedTime && !Number.isNaN(parsedTime.getTime())
                                                                    ? parsedTime.toLocaleTimeString()
                                                                    : 'N/A'}
                                                            </td>

                                                            <td
                                                                className="py-3"
                                                                onClick={e => e.stopPropagation()}
                                                            >
                                                                {isBlocked ? (
                                                                    <button
                                                                        type="button"
                                                                        disabled={Boolean(busyIp)}
                                                                        onClick={() =>
                                                                            handleToggleBlockIp(ip, 'unblock')
                                                                        }
                                                                        className="px-3 py-1 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-mono font-bold rounded transition-all disabled:opacity-50"
                                                                    >
                                                                        {busyIp === ip
                                                                            ? '...'
                                                                            : '🔓 UNBLOCK IP'}
                                                                    </button>
                                                                ) : (
                                                                    <button
                                                                        type="button"
                                                                        disabled={Boolean(busyIp) || ip === 'Unknown'}
                                                                        onClick={() =>
                                                                            handleToggleBlockIp(ip, 'block')
                                                                        }
                                                                        className={`px-3 py-1 text-xs font-bold rounded transition-all disabled:opacity-50 ${isAttack
                                                                            ? 'bg-red-600 hover:bg-red-700 text-white'
                                                                            : 'bg-white/10 hover:bg-white/20 text-white'
                                                                            }`}
                                                                    >
                                                                        {busyIp === ip
                                                                            ? '...'
                                                                            : 'BLOCK IP'}
                                                                    </button>
                                                                )}
                                                            </td>

                                                        </tr>
                                                    );
                                                })}

                                            </tbody>
                                        </table>
                                    </div>
                                )}
                            </div>

                            {/* EVENT INSPECTOR */}
                            {inspectedLog && (
                                <div className="bg-black/75 backdrop-blur-md border border-cyan-500/40 rounded p-5 space-y-3">

                                    <div className="flex justify-between items-center border-b border-white/10 pb-2">

                                        <span className="text-xs font-mono font-bold uppercase text-cyan-300">
                                            EVENT FORENSIC INSPECTOR
                                        </span>

                                        <button
                                            type="button"
                                            onClick={() => setInspectedLog(null)}
                                            className="text-xs font-mono px-2.5 py-1 bg-white/10 hover:bg-white/20 rounded"
                                        >
                                            CLOSE ✕
                                        </button>

                                    </div>

                                    <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs font-mono">

                                        <div>
                                            <span className="opacity-60 block">IP ADDRESS</span>
                                            <strong className="text-yellow-300">
                                                {inspectedLog.ip_address || 'Unknown'}
                                            </strong>
                                        </div>

                                        <div>
                                            <span className="opacity-60 block">ATTACK TYPE</span>
                                            <strong>
                                                {inspectedLog.attack_type ||
                                                    inspectedLog.type ||
                                                    'NORMAL_TRAFFIC'}
                                            </strong>
                                        </div>

                                        <div>
                                            <span className="opacity-60 block">METHOD</span>
                                            <strong>
                                                {inspectedLog.method || 'GET'}
                                            </strong>
                                        </div>

                                        <div>
                                            <span className="opacity-60 block">TOTAL IP HITS</span>
                                            <strong>
                                                {ipHitCounts[
                                                    (inspectedLog.ip_address || '').trim()
                                                ] || 1}x
                                            </strong>
                                        </div>

                                    </div>

                                    <div className="text-xs font-mono bg-black/50 p-3 rounded border border-white/10 break-all">
                                        <span className="opacity-60 block mb-1">
                                            FULL ENDPOINT / PAYLOAD
                                        </span>

                                        <span className="text-cyan-300">
                                            {inspectedLog.endpoint || '/'}
                                        </span>
                                    </div>

                                </div>
                            )}

                        </div>
                    )}

                </main>
            </div>

            <Chatbot />

        </div>
    );
}

export default App;
