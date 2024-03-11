## JWT 인증 

발급 된 JWT는 `travel_plan`(https://github.com/IF-TG/spring) 에서 사용되어 `JwtAuthenticationFilter` 에서 `restTemplate`를 통해 이 서버의 `JwtAuthenticationFilter`에서 검증하게 된다. 

### JwtAuthenticationFilter (travel_plan)

https://github.com/IF-TG/spring/wiki/JWT-%EC%9D%B8%EC%A6%9D

### JwtAuthenticationFilter (authentication_server)

<details>
 <summary>전체 코드</summary>

```java

@RequiredArgsConstructor
@Slf4j
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {
    private final JwtParserForAuthentication jwtParserForAuthentication;

    @Value("${security.jwt.header}")
    private String jwtHeader;
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        String jwt = request.getHeader(jwtHeader);
        if (jwt == null){
            filterChain.doFilter(request, response);
            return;
        }
        Claims payload = jwtParserForAuthentication.getClaims(jwt);
        String sub = String.valueOf(payload.get("sub"));
        List<String> role = null;
        if (payload.get("role") instanceof List){
            role = (List<String>) payload.get("role");
        }else{
            throw new CustomException(StatusCode.NOT_VALID_TOKEN);
        }
        List<GrantedAuthority> grant = role.stream().map(SimpleGrantedAuthority::new).collect(Collectors.toList());
        UsernamePasswordAuthenticationToken authenticationToken = new UsernamePasswordAuthenticationToken(sub, null, grant);
        authenticationToken.setDetails(new JwtTokenDetails(payload.getExpiration(), payload.getId(), payload.getIssuedAt()));
        SecurityContextHolder.getContext().setAuthentication(authenticationToken);
        filterChain.doFilter(request, response);
    }


    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) throws ServletException {
        boolean isMatchToken = new AntPathMatcher().match("/token", request.getRequestURI());
        boolean isMatchUserInfo = new AntPathMatcher().match("/userInfo", request.getRequestURI());
        return !((isMatchToken||isMatchUserInfo));
    }

}

```

</details>


```java

protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        String jwt = request.getHeader(jwtHeader);
        if (jwt == null){
            filterChain.doFilter(request, response);
            return;
        }
        Claims payload = jwtParserForAuthentication.getClaims(jwt);
        String sub = String.valueOf(payload.get("sub"));
        List<String> role = null;
        if (payload.get("role") instanceof List){
            role = (List<String>) payload.get("role");
        }else{
            throw new CustomException(StatusCode.NOT_VALID_TOKEN);
        }
        List<GrantedAuthority> grant = role.stream().map(SimpleGrantedAuthority::new).collect(Collectors.toList());
        UsernamePasswordAuthenticationToken authenticationToken = new UsernamePasswordAuthenticationToken(sub, null, grant);
        authenticationToken.setDetails(new JwtTokenDetails(payload.getExpiration(), payload.getId(), payload.getIssuedAt()));
        SecurityContextHolder.getContext().setAuthentication(authenticationToken);
        filterChain.doFilter(request, response);
    }

```

설정 값으로 사용하고 있는 `jwtHeader`로 파라미터 즉 JWT를 가져온다. 만약 존재하지 않는다면 다른 요청(oauth2 등)일 수 있으므로 다음 체인으로 넘긴다. 만약 존재한다면 `JwtParserForAuthentication` 를 통행 JWT를 파싱하여 `Claims`를 가져온다. 이렇게 가져오느 Claims를 이용하여 `Authentication` 중 `UsernamePasswordAuthenticationToken`에 담았다. 이때 토큰 파기 요청일 수 있으므로 해당 요청을 위한 추가 정보를 저장했다.

### JwtParserForAuthentication

<details>
 <summary>전체코드</summary>

```java

@Component
@Slf4j
@RequiredArgsConstructor
public class JwtParserForAuthenticationImpl implements JwtParserForAuthentication{
    private final JwtLocatorSecretKey jwtLocatorSecretKey;
    private final BlackListJwtManager blackListJwtManager;
    private final JwtExpirationService jwtExpirationService;

    @Value("${security.jwt.issuer}")
    private String issuer;

    @Override
    public Claims getClaims(String jwt){
        Jws<Claims> claimsJws = null;
        try {
            claimsJws = Jwts.parser()
                    .keyLocator(jwtLocatorSecretKey)
                    .requireIssuer(issuer)
                    .build()
                    .parseSignedClaims(jwt);
        }catch(ExpiredJwtException e){
            log.debug("{} 는 만됴되었습니다.", jwt);
            throw new CustomException(StatusCode.EXPIRED_TOKEN);
        }catch(Exception e){
            log.debug("",e);
            throw new CustomException(StatusCode.NOT_VALID_TOKEN);
        }
        Claims payload = getPayload(claimsJws);
        checkBlackList(payload);
        jwtExpirationService.isIatOver(payload.getSubject(), payload.getIssuedAt());
        return payload;

    }

    private static Claims getPayload(Jws<Claims> claimsJws) {
        Check.notNull(claimsJws, StatusCode.NOT_VALID_TOKEN);
        Claims payload = claimsJws.getPayload();
        Check.notNull(payload.get("sub"), StatusCode.NOT_VALID_TOKEN);
        Check.notNull(payload.get("jti"), StatusCode.NOT_VALID_TOKEN);
        Check.notNull(payload.get("iat"), StatusCode.NOT_VALID_TOKEN);
        return payload;
    }

    private void checkBlackList(Claims payload) {
        if (blackListJwtManager.isBlackListJwt(String.valueOf(payload.get("jti")))){
            throw new CustomException(StatusCode.NOT_VALID_TOKEN);
        }
    }
}


```

</details>

```java

@Override
    public Claims getClaims(String jwt){
        Jws<Claims> claimsJws = null;
        try {
            claimsJws = Jwts.parser()
                    .keyLocator(jwtLocatorSecretKey)
                    .requireIssuer(issuer)
                    .build()
                    .parseSignedClaims(jwt);
        }catch(ExpiredJwtException e){
            log.debug("{} 는 만됴되었습니다.", jwt);
            throw new CustomException(StatusCode.EXPIRED_TOKEN);
        }catch(Exception e){
            log.debug("",e);
            throw new CustomException(StatusCode.NOT_VALID_TOKEN);
        }
        Claims payload = getPayload(claimsJws);
        checkBlackList(payload);
        jwtExpirationService.isIatOver(payload.getSubject(), payload.getIssuedAt());
        return payload;
    }

```

해당 코드는 JWT를 파싱한다. JJWT의 `keyLocator`를 사용하여 동적 키를 가져와 검증한다. `keyLocator`는 `Locator<Key>`의 구현체로 발급할 때 사용된 `JwtSecretKey` 를 통해 키를 가져온다. 이때 `jwtExpirationService`는 해당 `sub`의 jwt가 `iat` 즉 발급 날짜가 서버에서 해당 `sub`를 위한 토큰을 발급한 시간보다 이전인지 확인한다. 즉 `refresh`나 파기하면 그 이전에 만들어진 sub의 토큰을 거부한다. 

```java

@RequiredArgsConstructor
@Component
public class JwtLocatorSecretKey implements Locator<Key> {
    private final JwtSecretKey jwtSecretKey;

    @Override
    public Key locate(Header header) {
        String kid = header.get("kid").toString();
        return getKey(jwtSecretKey.getSignatureKey(kid));
    }

    private static Key getKey(String key) {
        byte[] keyBytes = Decoders.BASE64.decode(key);
        return Keys.hmacShaKeyFor(keyBytes);
    }
}

```

### UserTokenController

```java

@GetMapping("/token")
    public UserIdAndAuthorities tokenAuthentication(){
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        List<String> authorities = authentication.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList();
        String userId = authentication.getName();

        return new UserIdAndAuthorities(userId, authorities);
    }

```

최종적으로 다음 컨트롤러에서 `SecurityContextHolder`에서 인증 정보를 가져와 `@ResponseBody`로 userId와 권한들을 반환한다.

