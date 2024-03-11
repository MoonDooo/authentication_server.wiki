# JWT 블랙리스트 및 갱신

JWT를 관리하기 위해서 블랙 리스트를 통한 로그아웃과 갱신을 지원한다. 각각 `JwtBlackListFilter`와 `JwtRefreshFilter`에서 지원한다. `JwtBlackListFilter`는 `JwtAuthenticationFilter`를 통해 인증된 이후에 해당 인증 정보를 통해 블랙리스트를 지원한다. `JwtRefreshFilter`는 쿼리 파라미터로 `refresh`를 받으며 해당 정보를 확인하고 새롭게(refresh token을 포함한) 토큰들을 반환한다.

## JwtBlackListFilter

<details>
 <summary>전체코드</summary>

```java

@Component
public class JwtBlackListFilter extends OncePerRequestFilter {
    @Setter
    private RequestMatcher blackJwtMatcher;
    private final BlackListJwtManager blackListJwtManager;
    private final JwtExpirationService jwtExpirationService;
    @Value("${security.jwt.header}")
    private String jwtHeader;

    @Autowired
    public JwtBlackListFilter(BlackListJwtManager blackListJwtManager, JwtExpirationService jwtExpirationService) {
        this.blackListJwtManager = blackListJwtManager;
        this.jwtExpirationService = jwtExpirationService;
        this.blackJwtMatcher = request -> {
            boolean uriMatch = new AntPathMatcher().match("/token", request.getRequestURI());
            boolean isDelete = request.getMethod().equals(HttpMethod.DELETE.name());
            return uriMatch&&isDelete;
        };
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        if (blackJwtMatcher.matches(request)){
            Authentication auth = SecurityContextHolder.getContext().getAuthentication();
            if (!auth.isAuthenticated()){
                throw new CustomException(StatusCode.AUTHENTICATION_FAILED);
            }
            JwtTokenDetails details = (JwtTokenDetails) auth.getDetails();
            Check.notNull(details, StatusCode.Internal_Server_Error);
            blackListJwtManager.addBlackListJwt(details.getExp().getTime(), details.getId());
            jwtExpirationService.expTime(auth.getName(), new Date());
        }else{
            filterChain.doFilter(request,response);
        }
    }
}

```

</details>

```java

@Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        if (blackJwtMatcher.matches(request)){
            Authentication auth = SecurityContextHolder.getContext().getAuthentication();
            if (!auth.isAuthenticated()){
                throw new CustomException(StatusCode.AUTHENTICATION_FAILED);
            }
            JwtTokenDetails details = (JwtTokenDetails) auth.getDetails();
            Check.notNull(details, StatusCode.Internal_Server_Error);
            blackListJwtManager.addBlackListJwt(details.getExp().getTime(), details.getId());
            jwtExpirationService.expTime(auth.getName(), new Date());
        }else{
            filterChain.doFilter(request,response);
        }
    }

```

먼저 토큰 파기를 요청하는 `request`인지 확인한다. 이후 `ScurityContextHolder`을 통해 인증 정보를 가져온다. 이후 `BlackListJwtManager`를 통해 해당 토큰 id, `jti`를 저장한다. `JwtExpirationService`는 만료시키거나 갱신했을 경우 이전 토큰을 무효화 시키기 위한 클래스로, `Date`를 저장한다. 때문에 공격자가 블랙리스트된 토큰의 `refresh`를 통해 새롭게 토큰을 만드는 경우를 막았다. 

### BlackListJwtManager

```java

@Component
@RequiredArgsConstructor
public class BlackListJwtManagerImpl implements BlackListJwtManager {
    private final StringRedisTemplate stringRedisTemplate;

    private final String blackListJtiPrefix = "bl_" ;

    @Override
    public boolean isBlackListJwt(String jti){
        String b = stringRedisTemplate.opsForValue().get(blackListJtiPrefix + jti);
        return b != null && b.equals("true");
    }

    @Override
    public void addBlackListJwt(long expMillis, String jti){
        long nowMillis = System.currentTimeMillis();
        long diffSeconds = Math.max((expMillis - nowMillis / 1000), 1);
        stringRedisTemplate.opsForValue().set(blackListJtiPrefix+jti, "true", diffSeconds, TimeUnit.SECONDS);
    }
}

```

`addBlackListJwt`를 통해 redis에 저장한다. 이때 토큰의 만료 시간과 현재 시간을 비교하여 해당 토큰의 유효 시간 만큼 블랙리스트를 관리한다.  블랙리스트인지 확인하는 `isBlackListJwt`는 jwt를 파싱하는 역할을 맡는 클래스에서 사용하여 만료된 토큰을 확인한다. 


### JwtExpirationService

```java

@Service
public class JwtExpirationServiceImpl implements JwtExpirationService {
    private final RedisTemplate<String,Date> redisTemplate;

    public JwtExpirationServiceImpl(RedisTemplate<String, Date> redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @Override
    public void isIatOver(String sub, Date iat){
        Date lastIat = redisTemplate.opsForValue().get(sub);
        if (lastIat == null) return;

        // jwt의 iat은 초 단위이므로
        Date lastIatMinusOneSecond = new Date(lastIat.getTime() - 1000);

        if (iat.before(lastIatMinusOneSecond)) {
            throw new CustomException(StatusCode.EXPIRED_TOKEN);
        }
    }

    @Override
    public void expTime(String sub, Date iat){
        redisTemplate.opsForValue().set(sub, iat);
    }

}

```

`JwtExpirationService` 는 사용자가 토큰을 파기하거나 갱신할 때 이전 토큰들을 무효화한다. 이때 jwt는 초단위이기 때문에 만료 기준 시간을 1초 늦추었다. 사용자마다 저장하게 되므로 이후 사용자가 많아진다면 `mysql`가 고려된다.

## JwtRefreshFilter

<details>
 <summary>전체 코드</summary>

```java

@Component
public class JwtRefreshFilter extends OncePerRequestFilter {
    private final JwtRefreshService jwtRefreshService;
    private final JwtParserForAuthentication jwtParserForAuthentication;
    private final JwtExpirationService jwtExpirationService;

    @Value("${security.jwt.header}")
    private String jwtHeader;
    private final String refreshParam = "refresh";
    private RequestMatcher refreshJwtMatcher;

    @Autowired
    public JwtRefreshFilter(BlackListJwtManager blackListJwtManager, JwtParserForAuthentication jwtParserForAuthentication, JwtRefreshService jwtRefreshService, JwtParserForAuthentication jwtParserForAuthentication1, JwtExpirationService jwtExpirationService) {
        this.jwtRefreshService = jwtRefreshService;
        this.jwtParserForAuthentication = jwtParserForAuthentication1;
        this.jwtExpirationService = jwtExpirationService;
        this.refreshJwtMatcher = request -> {
            boolean uriMatch = new AntPathMatcher().match("/token", request.getRequestURI());
            boolean isPut = request.getMethod().equals(HttpMethod.PUT.name());
            return uriMatch&&isPut;
        };
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        if (refreshJwtMatcher.matches(request)){
            String refreshToken = request.getParameter(refreshParam);
            Claims claims = jwtParserForAuthentication.getClaims(refreshToken);
            Check.notNull(claims, StatusCode.EXPIRED_TOKEN);
            Check.notNull(claims.getSubject(), StatusCode.NOT_VALID_TOKEN);
            OAuth2ResponseDto refresh = jwtRefreshService.refresh(Long.valueOf(claims.getSubject()));
            jwtExpirationService.expTime(claims.getSubject(), new Date());
            response.setContentType(ContentType.APPLICATION_JSON.getType());
            response.setCharacterEncoding("UTF-8");
            response.getWriter().write(new ObjectMapper().writeValueAsString(refresh));
        }else{
            filterChain.doFilter(request, response);
        }
    }
}

```

</details>

```java

@Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        if (refreshJwtMatcher.matches(request)){
            String refreshToken = request.getParameter(refreshParam);
            Claims claims = jwtParserForAuthentication.getClaims(refreshToken);
            Check.notNull(claims, StatusCode.EXPIRED_TOKEN);
            Check.notNull(claims.getSubject(), StatusCode.NOT_VALID_TOKEN);
            OAuth2ResponseDto refresh = jwtRefreshService.refresh(Long.valueOf(claims.getSubject()));
            jwtExpirationService.expTime(claims.getSubject(), new Date());
            response.setContentType(ContentType.APPLICATION_JSON.getType());
            response.setCharacterEncoding("UTF-8");
            response.getWriter().write(new ObjectMapper().writeValueAsString(refresh));
        }else{
            filterChain.doFilter(request, response);
        }
    }

```

갱신 필터는 인증 필터보다 앞서 사용된다. 인증 단계와 동일하게 `JwtParserForAuthentication`를 통해 파싱되며 블랙리스트와 이전 만료 시간을 검사한다. 이후 `JwtRefreshService`의 refresh를 호출하여 새로운 토큰을 발급한다.

### JwtRefreshService

```java

@Slf4j
@Service
@RequiredArgsConstructor
public class JwtRefreshServiceImpl implements JwtRefreshService{
    private final UserJwtTokenService userJwtTokenService;
    private final UserRepository userRepository;

    @Override
    public OAuth2ResponseDto refresh(Long sub){
        Optional<User> user = userRepository.findByUserIdWithUserAuthorities(sub);
        if (user.isPresent()){
            return userJwtTokenService.createJWT(user.get());
        }else{
            log.debug("존재하지 않는 유저 정보 > {}" , sub);
            throw new CustomException(StatusCode.AUTHENTICATION_FAILED);
        }
    }
}

```

`JwtRefreshFilter`를 통해 받은 user의 id로 데이터베이스에 검색하여 OAuth2 발급과 마찬가지로 jwt를 발급하여 반환한다.