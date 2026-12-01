import { fetchApi } from "./api";

export type MonitoringState = "Running" | "Stopped" | "Error";

export interface LocalSensorControlState {
  reachable: boolean;
  isLocalHost: boolean;
  monitoringStatus: MonitoringState | null;
  detail: string;
  pid?: number | null;
}

interface ControlGrantResponse {
  controller_url: string;
  grant: Record<string, unknown>;
}

export async function queryLocalSensorStatus(sensorId: string): Promise<LocalSensorControlState> {
  try {
    const bundle = await fetchApi<ControlGrantResponse>(`/sensors/${sensorId}/control-grant`, {
      method: "POST",
      body: JSON.stringify({ action: "status" }),
    });
    const res = await fetch(`${bundle.controller_url}/status`, {
      method: "GET",
      cache: "no-store",
      headers: {
        "X-Sentinel-Grant": JSON.stringify(bundle.grant),
      },
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 404 || data?.local_host_match === false) {
      return {
        reachable: true,
        isLocalHost: false,
        monitoringStatus: null,
        detail: "Remote sensor (enrolled on a different computer).",
      };
    }
    if (!res.ok) {
      return {
        reachable: true,
        isLocalHost: false,
        monitoringStatus: null,
        detail: data?.error || `Controller returned HTTP ${res.status}`,
      };
    }
    return {
      reachable: true,
      isLocalHost: true,
      monitoringStatus: (data.monitoring_status as MonitoringState) || "Stopped",
      detail: data.detail || "Local controller active",
      pid: data.pid ?? null,
    };
  } catch {
    return {
      reachable: false,
      isLocalHost: false,
      monitoringStatus: null,
      detail: "Local controller not running on 127.0.0.1:7432",
    };
  }
}

export async function triggerLocalSensorMonitoring(
  sensorId: string,
  action: "start" | "stop"
): Promise<LocalSensorControlState> {
  const bundle = await fetchApi<ControlGrantResponse>(`/sensors/${sensorId}/control-grant`, {
    method: "POST",
    body: JSON.stringify({ action }),
  });

  let res: Response;
  try {
    res = await fetch(`${bundle.controller_url}/${action}`, {
      method: "POST",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        "X-Sentinel-Grant": JSON.stringify(bundle.grant),
      },
      body: "{}",
    });
  } catch {
    throw new Error(
      "Local controller is not running on http://127.0.0.1:7432. Start it via `python sensor/install.py --controller`, or control directly using `--start` / `--stop`."
    );
  }

  const data = await res.json().catch(() => ({}));
  if (res.status === 404 || data?.local_host_match === false) {
    throw new Error("This sensor belongs to a remote computer and cannot be started or stopped from this host.");
  }
  if (!res.ok) {
    throw new Error(data?.error || data?.detail || `Local controller returned HTTP ${res.status}`);
  }

  return {
    reachable: true,
    isLocalHost: true,
    monitoringStatus: (data.monitoring_status as MonitoringState) || (action === "start" ? "Running" : "Stopped"),
    detail: data.detail || (action === "start" ? "Monitoring started." : "Monitoring stopped."),
    pid: data.pid ?? null,
  };
}
