//! The Internet connection profile and its cost (metered or not), from the
//! Windows Runtime `NetworkInformation` API. "Set as metered connection" in
//! Windows settings, and mobile broadband, make a profile metered.

use ::windows::Networking::Connectivity::{NetworkCostType, NetworkInformation};
use nwl_core::network::Detected;

pub struct ConnectionProfile;

impl ConnectionProfile {
    fn query() -> ::windows::core::Result<Detected> {
        let Ok(profile) = NetworkInformation::GetInternetConnectionProfile() else {
            // No Internet connection.
            return Ok(Detected::default());
        };
        let name = profile.ProfileName()?.to_string_lossy();
        let cost = profile.GetConnectionCost()?;
        let metered = classify(
            cost.NetworkCostType()?,
            cost.Roaming().unwrap_or(false),
            cost.OverDataLimit().unwrap_or(false),
            cost.ApproachingDataLimit().unwrap_or(false),
        );
        Ok(Detected { name: Some(name).filter(|n| !n.is_empty()), metered })
    }
}

/// Metered or not, as Windows' guidance for apps reads a connection cost:
/// a fixed or variable plan is metered, and so is any connection that is
/// roaming or over (or nearly at) its data limit, whatever its plan.
/// `None` when Windows doesn't know.
fn classify(cost: NetworkCostType, roaming: bool, over_limit: bool, near_limit: bool) -> Option<bool> {
    if roaming
        || over_limit
        || near_limit
        || cost == NetworkCostType::Fixed
        || cost == NetworkCostType::Variable
    {
        Some(true)
    } else if cost == NetworkCostType::Unrestricted {
        Some(false)
    } else {
        None
    }
}

impl crate::network::NetworkProbe for ConnectionProfile {
    fn name(&self) -> &'static str {
        "Windows connection profile"
    }

    fn detect(&mut self) -> Detected {
        Self::query().unwrap_or_else(|e| {
            tracing::debug!("connection profile query failed: {e}");
            Detected::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roaming_and_data_limits_count_as_metered() {
        use NetworkCostType as C;
        assert_eq!(classify(C::Unrestricted, false, false, false), Some(false));
        assert_eq!(classify(C::Fixed, false, false, false), Some(true));
        assert_eq!(classify(C::Unrestricted, true, false, false), Some(true), "roaming");
        assert_eq!(classify(C::Unrestricted, false, true, false), Some(true), "over the limit");
        assert_eq!(classify(C::Unrestricted, false, false, true), Some(true), "near the limit");
        assert_eq!(classify(C::Unknown, false, false, false), None);
    }
}
