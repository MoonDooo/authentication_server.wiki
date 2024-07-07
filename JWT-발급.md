## JWT 발급

스프링 시큐리티는 `OAuth2` 인증이 끝나면 `AuthenticationSuccessHandler` 구현체를 호출한다. 이때 인증된 `Authentication` 와 `HttpServletRequest`를 이용하여 JWT를 발급하여 반환한다. JWT의 `sub`는 `OAuth2AuthorizedClientRepository`에서 저장한 인증된 사용자의 데이터베이스 상의 id를 넣는다. 또한 동적 키를 사용하기 때만에 `kid`로 서명키를 가리키는 `UUID`를 넣어주었다. 동일하게 블랙 리스트에 사용하기 위한 토큰 id도 `UUID`로 적용했다. 

### 전체코드

<details>
 <summary>CustomAuthenticationSuccessHandler</summary>

```java
@Slf4j
@Component
@RequiredArgsConstructor
public class CustomAuthenticationSuccessHandler implements AuthenticationSuccessHandler {
    private final OAuth2LoginRegistrationIdResolver oAuth2LoginRegistrationIdResolver;
    private final UserRepository userRepository;
    private final UserJwtTokenService userJwtTokenService;
    @Override
    @SneakyThrows
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication){
        String registrationId = oAuth2LoginRegistrationIdResolver.getRegistrationId(request);
        OAuth2AuthenticatedPrincipal responsePrincipal = (OAuth2AuthenticatedPrincipal)authentication.getPrincipal();
        OAuth2AuthorizedClientUserInfoDto oAuth2AuthorizedClientUserInfo = new OAuth2AuthorizedClientUserInfoDto(
                registrationId,
                responsePrincipal.getAttributes()
        );
        String id = null;
        switch (registrationId){
            case "naver"->{
                NaverOAuth2Dto naverUser = OAuth2AuthorizedClientConverterFactory.getConverter(NaverOAuth2Dto.class).convert(oAuth2AuthorizedClientUserInfo);
                id = Objects.requireNonNull(naverUser).getAttribute("id");
            }
            case "kakao"->{
                log.info("추후 개발 > 사업자 등록 전 사용자 정보 가져올 수 없음");
            }
        }
        responseJWT(response, id, registrationId);
    }

    private void responseJWT(HttpServletResponse response, String id, String registrationId) throws IOException {
        Check.notNull(id, StatusCode.Internal_Server_Error);
        Optional<User> findUser = userRepository.findByRegistrationIdAndOauth2IdWithOAuth2UserAndAuthorities(registrationId, id);
        if (findUser.isPresent()){
            response.setStatus(HttpServletResponse.SC_OK);
            response.setContentType(ContentType.APPLICATION_JSON.getType());
            response.setCharacterEncoding("UTF-8");
            response.getWriter().write(new ObjectMapper().writeValueAsString(userJwtTokenService.createJWT(findUser.get())));
        }else{
            log.debug("유저 정보를 찾을 수 없습니다.");
            throw new CustomException(StatusCode.Internal_Server_Error);
        }
    }
}
```

</details>

<details>
 <summary>UserJwtTokenService</summary>

```java

@Service
@RequiredArgsConstructor
public class UserJwtTokenServiceImpl implements UserJwtTokenService{
    private final JwtTokenProvider jwtTokenProvider;
    @Override
    public OAuth2ResponseDto createJWT(User user){
        Map<String, Object> info = new HashMap<>();
        List<String> roleList = user.getUserAuthorities().stream().map(auth -> auth.getRole().toString()).toList();
        info.put("role", roleList);
        String accessToken = jwtTokenProvider.createAccessToken(info, user.getId().toString());
        String refreshToken = jwtTokenProvider.createRefreshToken(new HashMap<>(), user.getId().toString());
        return  OAuth2ResponseDto.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .accessTokenExpiresIn(jwtTokenProvider.getAccessTokenValidityInMil())
                .refreshTokenExpiresIn(jwtTokenProvider.getRefreshTokenValidityInMil()).build();
    }
}

```

</details>

<details>
 <summary>JwtTokenProvider</summary>

```java

@Getter
@Component
@RequiredArgsConstructor
public class JwtTokenProviderImpl implements JwtTokenProvider {

    private final JwtSecretKey jwtSecretKey;

    @Value("${security.jwt.access-token.validity-milliseconds}")
    private long accessTokenValidityInMil;

    @Value("${security.jwt.refresh-token.validity-milliseconds}")
    private long refreshTokenValidityInMil;

    @Value("${security.jwt.issuer}")
    private String issuer;

    @Override
    public String createAccessToken(Map<String, Object> info, String userId) {
        KeyAndSerialNumberDto dto = jwtSecretKey.getCurrentAccessTokenKey();
        return JwtUtil.getToken(info, userId, dto.getSerialNumber(), dto.getKey(), accessTokenValidityInMil, issuer);
    }

    @Override
    public String createRefreshToken(Map<String, Object> info, String userId) {
        KeyAndSerialNumberDto dto = jwtSecretKey.getCurrentRefreshTokenKey();
        return JwtUtil.getToken(info, userId, dto.getSerialNumber(), dto.getKey(), refreshTokenValidityInMil, issuer);
    }

    @Override
    public long getAccessTokenValidityInMil() {
        return accessTokenValidityInMil;
    }

    @Override
    public long getRefreshTokenValidityInMil() {
        return refreshTokenValidityInMil;
    }
}


```

</details>

<details>
 <summary>JwtSecretKey</summary>

```java

@Component
@Slf4j
public class JwtSecretKeyImpl implements JwtSecretKey {
    private String currentAccessTokenSignatureKey;
    private String currentAccessTokenSerialNumber;
    private String currentRefreshTokenSignatureKey;
    private String currentRefreshTokenSerialNumber;


    private final StringRedisTemplate stringRedisTemplate;

    @Autowired
    public JwtSecretKeyImpl(StringRedisTemplate stringRedisTemplate) {
        this.stringRedisTemplate = stringRedisTemplate;
    }

    @Override
    public String getSignatureKey(String serialNumber){
        return stringRedisTemplate.opsForValue().get(serialNumber);
    }

    @Override
    public KeyAndSerialNumberDto getCurrentAccessTokenKey(){
        return KeyAndSerialNumberDto
                .builder()
                .key(currentAccessTokenSignatureKey)
                .serialNumber(currentAccessTokenSerialNumber)
                .build();
    }

    @Override
    public KeyAndSerialNumberDto getCurrentRefreshTokenKey(){
        return KeyAndSerialNumberDto
                .builder()
                .key(currentRefreshTokenSignatureKey)
                .serialNumber(currentRefreshTokenSerialNumber)
                .build();
    }


    /**
     * access token
     */
    private void setAccessTokenSignatureKey(String secretKey){
        currentAccessTokenSignatureKey = secretKey;
        currentAccessTokenSerialNumber = UUID.randomUUID().toString();
        stringRedisTemplate.opsForValue().set(currentAccessTokenSerialNumber, currentAccessTokenSignatureKey, 20, TimeUnit.HOURS);
    }

    /**
     * refresh token
     */
    private void setRefreshTokenSignatureKey(String secretKey){
        currentRefreshTokenSignatureKey = secretKey;
        currentRefreshTokenSerialNumber = UUID.randomUUID().toString();
        stringRedisTemplate.opsForValue().set(currentRefreshTokenSerialNumber, currentRefreshTokenSignatureKey, 14, TimeUnit.DAYS);
    }

    @Scheduled(fixedDelay = 7200000)
    private void createAccessSignatureKey(){
        try{
            KeyGenerator keyGenerator = KeyGenerator.getInstance("HmacSHA256");
            SecretKey secretKey = keyGenerator.generateKey();
            setAccessTokenSignatureKey(Base64.getEncoder().encodeToString(secretKey.getEncoded()));
        } catch (NoSuchAlgorithmException e) {
            throw new CustomException(StatusCode.Internal_Server_Error);
        }
    }

    @Scheduled(fixedDelay = 86400000)
    private void createRefreshSignatureKey(){
        try{
            KeyGenerator keyGenerator = KeyGenerator.getInstance("HmacSHA256");
            SecretKey secretKey = keyGenerator.generateKey();
            setRefreshTokenSignatureKey(Base64.getEncoder().encodeToString(secretKey.getEncoded()));
        } catch (NoSuchAlgorithmException e) {
            throw new CustomException(StatusCode.Internal_Server_Error);
        }
    }
}

```

</details>

<details>
 <summary>JwtUtil</summary>

```java

public class JwtUtil {
    public static String getToken(Map<String, Object> info, String subject, String keySerialNumberKey, String signatureKey, long validityTime, String issuer) {
        Check.notNull(signatureKey, StatusCode.Internal_Server_Error);
        Check.notNull(validityTime, StatusCode.Internal_Server_Error);
        Claims claims = Jwts.claims().subject(subject).add(info).build();

        Date now = new Date();
        Date validity = new Date(now.getTime() + validityTime);

        Key accesstokenKey = getKey(signatureKey);

        return Jwts.builder()
                .claims(claims)
                .issuedAt(now)
                .issuer(issuer)
                .id(UUID.randomUUID().toString())
                .header().keyId(keySerialNumberKey).add("type", "JWT").and()
                .expiration(validity)
                .signWith(accesstokenKey)
                .compact();
    }

    private static Key getKey(String key) {
        byte[] keyBytes = Decoders.BASE64.decode(key);
        return Keys.hmacShaKeyFor(keyBytes);
    }
}

```


</details>

### CustomAuthenticationSuccessHandler

```java

@Override
    @SneakyThrows
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication){
        String registrationId = oAuth2LoginRegistrationIdResolver.getRegistrationId(request);
        OAuth2AuthenticatedPrincipal responsePrincipal = (OAuth2AuthenticatedPrincipal)authentication.getPrincipal();
        OAuth2AuthorizedClientUserInfoDto oAuth2AuthorizedClientUserInfo = new OAuth2AuthorizedClientUserInfoDto(
                registrationId,
                responsePrincipal.getAttributes()
        );
        String id = null;
        switch (registrationId){
            case "naver"->{
                NaverOAuth2Dto naverUser = OAuth2AuthorizedClientConverterFactory.getConverter(NaverOAuth2Dto.class).convert(oAuth2AuthorizedClientUserInfo);
                id = Objects.requireNonNull(naverUser).getAttribute("id");
            }
            case "kakao"->{
                log.info("추후 개발 > 사업자 등록 전 사용자 정보 가져올 수 없음");
            }
        }
        responseJWT(response, id, registrationId);
    }

    private void responseJWT(HttpServletResponse response, String id, String registrationId) throws IOException {
        Check.notNull(id, StatusCode.Internal_Server_Error);
        Optional<User> findUser = userRepository.findByRegistrationIdAndOauth2IdWithOAuth2UserAndAuthorities(registrationId, id);
        if (findUser.isPresent()){
            response.setStatus(HttpServletResponse.SC_OK);
            response.setContentType(ContentType.APPLICATION_JSON.getType());
            response.setCharacterEncoding("UTF-8");
            response.getWriter().write(new ObjectMapper().writeValueAsString(userJwtTokenService.createJWT(findUser.get())));
        }else{
            log.debug("유저 정보를 찾을 수 없습니다.");
            throw new CustomException(StatusCode.Internal_Server_Error);
        }
    }

```

`oAuth2LoginRegistrationIdResolver` 는 스프링 시큐리티의 `OAuth2AuthorizationRequestRedirectFilter`에서 사용하는 리졸버 중 일부를 개조하여 사용한다. oauth2의 인가 코드를 받는 필터의 조건을 가지며 `request`의 url`를 통해 `registrationId`를 가져온다. `OAuth2AuthorizedClientUserInfoDto` 는 커스텀한 `OAuth2AuthorizedClientRepository`에서 사용하는 것과 동일하게 사용자의 `Convert`되어 각각의 외부 인증 응답 구조에 맞게 변화된다. 이후 oauth2 인증 서버에서 준 `user`의 고유한 id를 가져와 데이터베이스 상의 user를 가져온다. 마지막으로 `UserJwtTokenService`의 `createToken`을 호출하여 json으로 반환한다.

### UserJwtTokenService

```java

@Service
@RequiredArgsConstructor
public class UserJwtTokenServiceImpl implements UserJwtTokenService{
    private final JwtTokenProvider jwtTokenProvider;
    @Override
    public OAuth2ResponseDto createJWT(User user){
        Map<String, Object> info = new HashMap<>();
        List<String> roleList = user.getUserAuthorities().stream().map(auth -> auth.getRole().toString()).toList();
        info.put("role", roleList);
        String accessToken = jwtTokenProvider.createAccessToken(info, user.getId().toString());
        String refreshToken = jwtTokenProvider.createRefreshToken(new HashMap<>(), user.getId().toString());
        return  OAuth2ResponseDto.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .accessTokenExpiresIn(jwtTokenProvider.getAccessTokenValidityInMil())
                .refreshTokenExpiresIn(jwtTokenProvider.getRefreshTokenValidityInMil()).build();
    }
}

```

이 코드에서는 `JwtTokenProvider`를 통해 `accessToken` 및 `refreshToken`을 발급한다. 이 둘의 서명키는 모두 다르며 동적으로 발급한다. 반환에는 ios에서 검사할 수 있도록 유효 시간을 넣어주었다. 

### JwtTokenProvider

```java

@Getter
@Component
@RequiredArgsConstructor
public class JwtTokenProviderImpl implements JwtTokenProvider {

    private final JwtSecretKey jwtSecretKey;

    @Value("${security.jwt.access-token.validity-milliseconds}")
    private long accessTokenValidityInMil;

    @Value("${security.jwt.refresh-token.validity-milliseconds}")
    private long refreshTokenValidityInMil;

    @Value("${security.jwt.issuer}")
    private String issuer;

    @Override
    public String createAccessToken(Map<String, Object> info, String userId) {
        KeyAndSerialNumberDto dto = jwtSecretKey.getCurrentAccessTokenKey();
        return JwtUtil.getToken(info, userId, dto.getSerialNumber(), dto.getKey(), accessTokenValidityInMil, issuer);
    }

    @Override
    public String createRefreshToken(Map<String, Object> info, String userId) {
        KeyAndSerialNumberDto dto = jwtSecretKey.getCurrentRefreshTokenKey();
        return JwtUtil.getToken(info, userId, dto.getSerialNumber(), dto.getKey(), refreshTokenValidityInMil, issuer);
    }

    @Override
    public long getAccessTokenValidityInMil() {
        return accessTokenValidityInMil;
    }

    @Override
    public long getRefreshTokenValidityInMil() {
        return refreshTokenValidityInMil;
    }
}

```

해당 코드에서는 `application.yml`에서 유효 시간 설정 값을 가져오고 `JwtSecretKey` 에서 동적 키를 발급 받아 `JwtUtil`를 통해 JWT를 발급한다. 

### JwtSecretKey

```java

private String currentAccessTokenSignatureKey;
    private String currentAccessTokenSerialNumber;
    private String currentRefreshTokenSignatureKey;
    private String currentRefreshTokenSerialNumber;
    private final StringRedisTemplate stringRedisTemplate;

    @Autowired
    public JwtSecretKeyImpl(StringRedisTemplate stringRedisTemplate) {
        this.stringRedisTemplate = stringRedisTemplate;
    }

    @Override
    public String getSignatureKey(String serialNumber){
        return stringRedisTemplate.opsForValue().get(serialNumber);
    }

    @Override
    public KeyAndSerialNumberDto getCurrentAccessTokenKey(){
        return KeyAndSerialNumberDto
                .builder()
                .key(currentAccessTokenSignatureKey)
                .serialNumber(currentAccessTokenSerialNumber)
                .build();
    }

    @Override
    public KeyAndSerialNumberDto getCurrentRefreshTokenKey(){
        return KeyAndSerialNumberDto
                .builder()
                .key(currentRefreshTokenSignatureKey)
                .serialNumber(currentRefreshTokenSerialNumber)
                .build();
    }

```

해당 부분에서는 발급한 키를 저장하고 반환한다. `currentAccessTokenSignatureKey` 는 현재 서명에 사용되고 있는 키이며, `currentAccessTokenSerialNumber`는 `Redis`에 key로 저장한 UUID이다. 키를 관리하는 `accessToken`과 `refreshToken` 모두 같은 키 구조를 가진다. 따라서 전적으로 UUID의 낮은 충돌 가능성에 의지한다. 

```java

/**
     * access token
     */
    private void setAccessTokenSignatureKey(String secretKey){
        currentAccessTokenSignatureKey = secretKey;
        currentAccessTokenSerialNumber = UUID.randomUUID().toString();
        stringRedisTemplate.opsForValue().set(currentAccessTokenSerialNumber, currentAccessTokenSignatureKey, 20, TimeUnit.HOURS);
    }

    /**
     * refresh token
     */
    private void setRefreshTokenSignatureKey(String secretKey){
        currentRefreshTokenSignatureKey = secretKey;
        currentRefreshTokenSerialNumber = UUID.randomUUID().toString();
        stringRedisTemplate.opsForValue().set(currentRefreshTokenSerialNumber, currentRefreshTokenSignatureKey, 14, TimeUnit.DAYS);
    }

    @Scheduled(fixedDelay = 7200000)
    private void createAccessSignatureKey(){
        try{
            KeyGenerator keyGenerator = KeyGenerator.getInstance("HmacSHA256");
            SecretKey secretKey = keyGenerator.generateKey();
            setAccessTokenSignatureKey(Base64.getEncoder().encodeToString(secretKey.getEncoded()));
        } catch (NoSuchAlgorithmException e) {
            throw new CustomException(StatusCode.Internal_Server_Error);
        }
    }

    @Scheduled(fixedDelay = 86400000)
    private void createRefreshSignatureKey(){
        try{
            KeyGenerator keyGenerator = KeyGenerator.getInstance("HmacSHA256");
            SecretKey secretKey = keyGenerator.generateKey();
            setRefreshTokenSignatureKey(Base64.getEncoder().encodeToString(secretKey.getEncoded()));
        } catch (NoSuchAlgorithmException e) {
            throw new CustomException(StatusCode.Internal_Server_Error);
        }
    }

```

해당 부분에서 키를 갱신한다. `accessToken`용 서명키는 유지 시간이 20시간이며 2시간(7200000ms) 마다 변경된다. `refresh`의 키는 유지 시간이 14일이며 24시간 즉 하루마다 변경된다. 이는 JWT의 `accessToken`과 `refreshToken`의 유효 시간이 각각 10시간, 7일이기 때문이다. @Scheduled에 대해 갱신된 키들은 현재 토큰 서명키를 변환하고 redis에 저장한다.


### JwtUtil

```java

public class JwtUtil {
    public static String getToken(Map<String, Object> info, String subject, String keySerialNumberKey, String signatureKey, long validityTime, String issuer) {
        Check.notNull(signatureKey, StatusCode.Internal_Server_Error);
        Check.notNull(validityTime, StatusCode.Internal_Server_Error);
        Claims claims = Jwts.claims().subject(subject).add(info).build();

        Date now = new Date();
        Date validity = new Date(now.getTime() + validityTime);

        Key accesstokenKey = getKey(signatureKey);

        return Jwts.builder()
                .claims(claims)
                .issuedAt(now)
                .issuer(issuer)
                .id(UUID.randomUUID().toString())
                .header().keyId(keySerialNumberKey).add("type", "JWT").and()
                .expiration(validity)
                .signWith(accesstokenKey)
                .compact();
    }

    private static Key getKey(String key) {
        byte[] keyBytes = Decoders.BASE64.decode(key);
        return Keys.hmacShaKeyFor(keyBytes);
    }
}

```

이 코드는 JWT를 제작하는 static 클래스이다. jjwt 라이브러리를 사용하여 동작한다.



