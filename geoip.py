import re

_PRIVATE = re.compile(
    r'^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|::1|fc|fd)'
)

# Country code → (lat, lon, name) — approximate centroids
_CENTROIDS = {
    'AD':(42.5,1.5,'Andorra'),'AE':(24.0,54.0,'UAE'),'AF':(33.0,65.0,'Afghanistan'),
    'AG':(17.1,-61.8,'Antigua'),'AL':(41.0,20.0,'Albania'),'AM':(40.0,45.0,'Armenia'),
    'AO':(-11.2,17.9,'Angola'),'AR':(-34.0,-64.0,'Argentina'),'AT':(47.3,13.3,'Austria'),
    'AU':(-27.0,133.0,'Australia'),'AZ':(40.5,47.5,'Azerbaijan'),
    'BA':(44.0,17.5,'Bosnia'),'BB':(13.2,-59.5,'Barbados'),'BD':(24.0,90.0,'Bangladesh'),
    'BE':(50.8,4.5,'Belgium'),'BF':(13.0,-2.0,'Burkina Faso'),'BG':(43.0,25.0,'Bulgaria'),
    'BH':(26.0,50.6,'Bahrain'),'BI':(-3.5,30.0,'Burundi'),'BJ':(9.3,2.3,'Benin'),
    'BN':(4.5,114.7,'Brunei'),'BO':(-17.0,-65.0,'Bolivia'),'BR':(-10.0,-55.0,'Brazil'),
    'BT':(27.5,90.5,'Bhutan'),'BW':(-22.0,24.0,'Botswana'),'BY':(53.0,28.0,'Belarus'),
    'BZ':(17.3,-88.5,'Belize'),
    'CA':(56.0,-96.0,'Canada'),'CD':(-4.0,24.0,'DR Congo'),'CF':(7.0,21.0,'C. African Rep.'),
    'CG':(-1.0,15.0,'Congo'),'CH':(47.0,8.0,'Switzerland'),'CI':(8.0,-5.5,'Ivory Coast'),
    'CL':(-30.0,-71.0,'Chile'),'CM':(6.0,12.0,'Cameroon'),'CN':(35.0,105.0,'China'),
    'CO':(4.0,-72.0,'Colombia'),'CR':(10.0,-84.0,'Costa Rica'),'CU':(22.0,-80.0,'Cuba'),
    'CV':(16.0,-24.0,'Cape Verde'),'CY':(35.0,33.0,'Cyprus'),'CZ':(50.0,15.5,'Czechia'),
    'DE':(51.0,10.0,'Germany'),'DJ':(11.5,43.0,'Djibouti'),'DK':(56.0,10.0,'Denmark'),
    'DO':(19.0,-70.7,'Dominican Rep.'),'DZ':(28.0,3.0,'Algeria'),
    'EC':(-2.0,-77.5,'Ecuador'),'EE':(59.0,25.0,'Estonia'),'EG':(27.0,30.0,'Egypt'),
    'ER':(15.0,39.0,'Eritrea'),'ES':(40.0,-4.0,'Spain'),'ET':(8.0,38.0,'Ethiopia'),
    'FI':(64.0,26.0,'Finland'),'FJ':(-18.0,178.0,'Fiji'),'FR':(46.0,2.0,'France'),
    'GA':(-1.0,11.8,'Gabon'),'GB':(54.0,-2.0,'United Kingdom'),'GE':(42.0,43.5,'Georgia'),
    'GH':(8.0,-1.0,'Ghana'),'GM':(13.5,-15.5,'Gambia'),'GN':(11.0,-10.7,'Guinea'),
    'GQ':(2.0,10.0,'Eq. Guinea'),'GR':(39.0,22.0,'Greece'),'GT':(15.5,-90.3,'Guatemala'),
    'GW':(12.0,-15.0,'Guinea-Bissau'),'GY':(5.0,-59.0,'Guyana'),
    'HN':(15.0,-86.5,'Honduras'),'HR':(45.2,15.5,'Croatia'),'HT':(19.0,-72.3,'Haiti'),
    'HU':(47.0,20.0,'Hungary'),
    'ID':(-5.0,120.0,'Indonesia'),'IE':(53.0,-8.0,'Ireland'),'IL':(31.5,35.0,'Israel'),
    'IN':(20.0,77.0,'India'),'IQ':(33.0,44.0,'Iraq'),'IR':(32.0,53.0,'Iran'),
    'IS':(65.0,-18.0,'Iceland'),'IT':(42.8,12.8,'Italy'),
    'JM':(18.2,-77.4,'Jamaica'),'JO':(31.0,36.0,'Jordan'),'JP':(36.0,138.0,'Japan'),
    'KE':(1.0,38.0,'Kenya'),'KG':(41.0,75.0,'Kyrgyzstan'),'KH':(13.0,105.0,'Cambodia'),
    'KI':(1.4,173.0,'Kiribati'),'KM':(-12.2,44.2,'Comoros'),'KN':(17.3,-62.7,'St Kitts'),
    'KP':(40.0,127.0,'North Korea'),'KR':(37.0,127.5,'South Korea'),'KW':(29.5,47.8,'Kuwait'),
    'KZ':(48.0,68.0,'Kazakhstan'),
    'LA':(18.0,103.0,'Laos'),'LB':(33.9,35.5,'Lebanon'),'LC':(13.9,-60.9,'St Lucia'),
    'LI':(47.1,9.5,'Liechtenstein'),'LK':(7.0,81.0,'Sri Lanka'),'LR':(6.5,-9.5,'Liberia'),
    'LS':(-29.5,28.2,'Lesotho'),'LT':(56.0,24.0,'Lithuania'),'LU':(49.8,6.1,'Luxembourg'),
    'LV':(57.0,25.0,'Latvia'),'LY':(25.0,17.0,'Libya'),
    'MA':(32.0,-5.0,'Morocco'),'MC':(43.7,7.4,'Monaco'),'MD':(47.0,29.0,'Moldova'),
    'ME':(42.5,19.3,'Montenegro'),'MG':(-20.0,47.0,'Madagascar'),'MK':(41.8,22.0,'N. Macedonia'),
    'ML':(17.0,-4.0,'Mali'),'MM':(22.0,98.0,'Myanmar'),'MN':(46.0,105.0,'Mongolia'),
    'MR':(20.0,-12.0,'Mauritania'),'MT':(35.9,14.4,'Malta'),'MU':(-20.3,57.5,'Mauritius'),
    'MV':(3.2,73.2,'Maldives'),'MW':(-13.5,34.0,'Malawi'),'MX':(23.0,-102.0,'Mexico'),
    'MY':(2.5,112.5,'Malaysia'),'MZ':(-18.0,35.0,'Mozambique'),
    'NA':(-22.0,17.0,'Namibia'),'NE':(17.0,8.0,'Niger'),'NG':(10.0,8.0,'Nigeria'),
    'NI':(13.0,-85.0,'Nicaragua'),'NL':(52.3,5.3,'Netherlands'),'NO':(62.0,10.0,'Norway'),
    'NP':(28.0,84.0,'Nepal'),'NR':(-0.5,166.9,'Nauru'),'NZ':(-41.0,174.0,'New Zealand'),
    'OM':(21.0,57.0,'Oman'),
    'PA':(9.0,-80.0,'Panama'),'PE':(-10.0,-76.0,'Peru'),'PG':(-6.0,147.0,'Papua NG'),
    'PH':(13.0,122.0,'Philippines'),'PK':(30.0,70.0,'Pakistan'),'PL':(52.0,20.0,'Poland'),
    'PT':(39.5,-8.0,'Portugal'),'PW':(7.5,134.6,'Palau'),'PY':(-23.0,-58.0,'Paraguay'),
    'QA':(25.5,51.2,'Qatar'),
    'RO':(46.0,25.0,'Romania'),'RS':(44.0,21.0,'Serbia'),'RU':(60.0,100.0,'Russia'),
    'RW':(-2.0,30.0,'Rwanda'),
    'SA':(25.0,45.0,'Saudi Arabia'),'SB':(-8.0,159.0,'Solomon Is.'),'SC':(-4.7,55.5,'Seychelles'),
    'SD':(15.0,30.0,'Sudan'),'SE':(62.0,15.0,'Sweden'),'SG':(1.4,103.8,'Singapore'),
    'SI':(46.1,14.8,'Slovenia'),'SK':(48.7,19.5,'Slovakia'),'SL':(8.5,-11.5,'Sierra Leone'),
    'SM':(43.9,12.5,'San Marino'),'SN':(14.0,-14.0,'Senegal'),'SO':(10.0,49.0,'Somalia'),
    'SR':(4.0,-56.0,'Suriname'),'SS':(7.0,30.0,'S. Sudan'),'ST':(1.0,7.0,'São Tomé'),
    'SV':(13.8,-88.9,'El Salvador'),'SY':(35.0,38.0,'Syria'),'SZ':(-26.5,31.5,'Eswatini'),
    'TD':(15.0,19.0,'Chad'),'TG':(8.0,1.2,'Togo'),'TH':(15.0,101.0,'Thailand'),
    'TJ':(39.0,71.0,'Tajikistan'),'TL':(-8.9,125.7,'Timor-Leste'),'TM':(40.0,60.0,'Turkmenistan'),
    'TN':(34.0,9.0,'Tunisia'),'TO':(-20.0,-175.0,'Tonga'),'TR':(39.0,35.0,'Turkey'),
    'TT':(11.0,-61.0,'Trinidad'),'TV':(-8.0,178.0,'Tuvalu'),'TZ':(-6.0,35.0,'Tanzania'),
    'UA':(49.0,32.0,'Ukraine'),'UG':(1.0,32.0,'Uganda'),'US':(38.0,-97.0,'United States'),
    'UY':(-33.0,-56.0,'Uruguay'),'UZ':(41.0,64.0,'Uzbekistan'),
    'VA':(41.9,12.5,'Vatican'),'VC':(13.3,-61.2,'St Vincent'),'VE':(8.0,-66.0,'Venezuela'),
    'VN':(16.0,108.0,'Vietnam'),'VU':(-16.0,167.0,'Vanuatu'),
    'WS':(-13.6,-172.3,'Samoa'),
    'YE':(15.5,48.0,'Yemen'),
    'ZA':(-29.0,25.0,'South Africa'),'ZM':(-15.0,30.0,'Zambia'),'ZW':(-20.0,30.0,'Zimbabwe'),
}

_geoip = None
_geoip_tried = False


def _load():
    global _geoip, _geoip_tried
    if _geoip_tried:
        return
    _geoip_tried = True
    try:
        from geoip2fast import GeoIP2Fast
        _geoip = GeoIP2Fast(verbose=False)
    except Exception as exc:
        print(f'[geoip] disabled: {exc}')


def lookup(ip: str):
    """Return geo dict or None. Private/loopback IPs always return None."""
    if _PRIVATE.match(ip):
        return None
    _load()
    if _geoip is None:
        return None
    try:
        result = _geoip.lookup(ip)
        code = result.country_code
        if not code or code == '--':
            return None
        centroid = _CENTROIDS.get(code)
        if not centroid:
            return None
        lat, lon, name = centroid
        return {
            'country':      name,
            'country_code': code,
            'city':         '',
            'lat':          lat,
            'lon':          lon,
        }
    except Exception:
        return None
